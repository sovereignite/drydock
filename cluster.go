// SPDX-License-Identifier: GPL-2.0-only
//
// Copyright (C) 2026 Sovereignite contributors

package drydock

import (
	"context"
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
}

// step is one step of the cluster setup. Each one is a unit of the Kubernetes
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
	{"istio", startUnit("istio-install.service")},
}

const (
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
	if err := c.machine.setEnvironment(ctx, c.addresses.environment()...); err != nil {
		return time.Time{}, err
	}
	return c.machine.RestartUnit(ctx, "cluster-addresses.service")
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
