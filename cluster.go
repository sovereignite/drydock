// SPDX-License-Identifier: GPL-2.0-only
//
// Copyright (C) 2026 Sovereignite contributors

package drydock

import (
	"context"
	"encoding/pem"
	"fmt"
	"log/slog"
	"time"

	pb "github.com/sovereignite/signal/v1"
	"google.golang.org/protobuf/types/known/timestamppb"
)

// cluster is what the steps of the setup work with.
type cluster struct {
	machine   *Machine
	addresses clusterAddresses
	// trustDomain is that of the mesh: the machine's name.
	trustDomain string
	signMesh    MeshCASigner
	// notRenewed says why the CA of the mesh is due for renewal and still the old
	// one. It is empty otherwise.
	notRenewed string
}

// environment returns the variables from which the units of the machine read the
// cluster's addresses and its trust domain.
func (c *cluster) environment() []string {
	return append(c.addresses.environment(), "CLUSTER_TRUST_DOMAIN="+c.trustDomain)
}

// step is one step of the cluster setup. All but one are a unit of the Kubernetes
// machine.
//
// A step can be interrupted at any point and is started again by the next call.
// When only drydock stopped, the start job went on in the machine, and starting
// the unit again joins it or finds it done. When the machine stopped, the unit
// runs from its beginning and finishes what is there; kubeadm-init.service
// starts the kubelet and waits for the kube-apiserver itself. drydock keeps
// nothing: systemd and the kube-apiserver know how far a step is.
type step struct {
	name string
	// run returns when the step completed its work.
	run func(c *cluster, ctx context.Context) (time.Time, error)
}

var steps = [...]step{
	{"addresses", (*cluster).setAddresses},
	{"kubeadm", startUnit("kubeadm-init.service")},
	{"cni", startUnit("cilium-install.service")},
	{"gateway-api", startUnit("gateway-api-install.service")},
	{meshCAStep, (*cluster).makeMeshCA},
	{"istio", startUnit("istio-install.service")},
	{"network-dns", startUnit("network-dns-install.service")},
	{"ipfs", startUnit("ipfs-install.service")},
	{"wireguard", startUnit("wireguard-install.service")},
}

const (
	// drydockProgram is this program, in the machine as on the host.
	drydockProgram = "/usr/bin/sovereignite-drydock"
	// MeshCACommand is the argument with which it runs MakeMeshCA.
	MeshCACommand = "mesh-ca"
	meshCAStep    = "mesh-ca"

	askInterval = 2 * time.Second
	// machineTimeout is the start timeout of systemd-nspawn@.service.
	machineTimeout = 2 * time.Minute
)

// setUp runs every step in order and reports each one when it starts, completes or
// fails. The first error ends it and names its step.
func (c *cluster) setUp(ctx context.Context, report func(*pb.BootstrapStep)) error {
	for _, step := range steps {
		report(&pb.BootstrapStep{Name: step.name, State: pb.BootstrapState_BOOTSTRAP_STATE_IN_PROGRESS})
		completedAt, err := step.run(c, ctx)
		report(stepEnd(step.name, completedAt, err))
		if err != nil {
			return fmt.Errorf("%s: %w", step.name, err)
		}
	}
	return nil
}

// stepEnd returns the state of a step that completed or failed, and logs it.
func stepEnd(name string, completedAt time.Time, err error) *pb.BootstrapStep {
	if err != nil {
		slog.Error("cluster setup step failed", "step", name, "error", err)
		return &pb.BootstrapStep{
			Name:  name,
			State: pb.BootstrapState_BOOTSTRAP_STATE_FAILED,
			Error: err.Error(),
		}
	}
	slog.Info("cluster setup step done", "step", name, "completed_at", completedAt)
	return &pb.BootstrapStep{
		Name:        name,
		State:       pb.BootstrapState_BOOTSTRAP_STATE_COMPLETE,
		CompletedAt: timestamppb.New(completedAt),
	}
}

func startUnit(unit string) func(*cluster, context.Context) (time.Time, error) {
	return func(c *cluster, ctx context.Context) (time.Time, error) {
		return c.machine.StartUnit(ctx, unit)
	}
}

// setAddresses waits for the machine, gives its units their environment and sets the
// address of the node. The environment is gone when the machine stops, so every
// call gives it again.
//
// The unit compares the addresses with those of a cluster that is there. It runs on
// every call because a call can come with other ones.
func (c *cluster) setAddresses(ctx context.Context) (time.Time, error) {
	if err := waitForMachine(ctx, c.machine); err != nil {
		return time.Time{}, err
	}
	if err := c.machine.setEnvironment(ctx, c.environment()...); err != nil {
		return time.Time{}, err
	}
	return c.machine.RestartUnit(ctx, "cluster-addresses.service")
}

// makeMeshCA runs drydock's own program in the machine, which has the same /usr,
// and has the request it writes signed. That program only asks if the cluster has
// no CA for its mesh or if the renewal is due.
//
// After a restart of the host nothing can be signed until the user has entered the
// PIN. A cluster whose mesh has a CA then goes on with it, and the next call tries
// again.
func (c *cluster) makeMeshCA(ctx context.Context) (time.Time, error) {
	var renewal bool
	var signErr error
	err := c.machine.Answer(ctx, func(ctx context.Context, request *pem.Block) ([]byte, error) {
		renewal = request.Headers[renewalHeader] != ""
		var certificates [][]byte
		if certificates, signErr = c.signMesh(ctx, request.Bytes); signErr != nil {
			return nil, signErr
		}
		var answer []byte
		for _, certificate := range certificates {
			answer = append(answer, encodeCertificate(certificate)...)
		}
		return answer, nil
	}, drydockProgram, MeshCACommand)
	if err != nil {
		if !renewal || signErr == nil {
			return time.Time{}, err
		}
		c.notRenewed = "the CA of the mesh was not renewed: " + signErr.Error()
		if pb.ErrorDetailOf(signErr).GetReason() == pb.ErrorReason_ERROR_REASON_KEY_HARDWARE_LOCKED {
			c.notRenewed = "the renewal of the mesh's CA waits for the PIN"
		}
		slog.Warn(c.notRenewed)
	}
	return time.Now(), nil
}

// waitForMachine waits until the systemd of the machine takes calls.
func waitForMachine(ctx context.Context, machine *Machine) error {
	deadline := time.Now().Add(machineTimeout)
	for {
		err := machine.answers(ctx)
		if err == nil {
			return nil
		}
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if !time.Now().Add(askInterval).Before(deadline) {
			return fmt.Errorf("the systemd of the machine does not answer: after %s: %w", machineTimeout, err)
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(askInterval):
		}
	}
}
