// SPDX-License-Identifier: GPL-2.0-only
//
// Copyright (C) 2026 Sovereignite contributors

package drydock

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"time"
)

const (
	kubeletUnit = "kubelet.service"

	// cniUnit installs the cluster's network. It is the only thing in drydock
	// that depends on which CNI the cluster uses; the CNI is not decided, and
	// this is the unit the operating system ships today.
	cniUnit = "cilium-install.service"
)

// step is one step of the cluster setup: a unit of the Kubernetes machine.
//
// A step can be interrupted at any point and is started again by the next call.
// When only drydock stopped, the start job went on in the machine, and starting
// the unit again joins it or finds it done. When the machine stopped, the unit
// runs from its beginning and finishes what is there. drydock itself keeps
// nothing: systemd and the kube-apiserver know how far a step is.
type step struct {
	name string
	unit string
}

var steps = [...]step{
	{name: "kubeadm", unit: "kubeadm-init.service"},
	{name: "cni", unit: cniUnit},
	{name: "gateway-api", unit: "gateway-api-install.service"},
	{name: "istio", unit: "istio-install.service"},
}

const (
	askInterval = 2 * time.Second
	// machineTimeout is the start timeout of systemd-nspawn@.service.
	machineTimeout = 2 * time.Minute
	// apiServerTimeout is how long kubeadm init itself waits for the control
	// plane (timeouts.controlPlaneComponentHealthCheck).
	apiServerTimeout = 4 * time.Minute
)

// stepResult is when the unit of a step finished its work.
type stepResult struct {
	name        string
	completedAt time.Time
}

// setUpCluster runs every step in order and returns their results. The first
// error ends it and names its step. begin is called with the name of each step
// before it starts.
func setUpCluster(
	ctx context.Context,
	machine *Machine,
	ula netip.Prefix,
	begin func(name string),
) ([]stepResult, error) {
	logULANotApplied(ula)
	results := make([]stepResult, 0, len(steps))
	for index, step := range steps {
		begin(step.name)
		if index == 0 {
			if err := resumeCluster(ctx, machine); err != nil {
				return nil, fmt.Errorf("%s: %w", step.name, err)
			}
		}
		completedAt, err := machine.StartUnit(ctx, step.unit)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", step.name, err)
		}
		slog.Info("cluster setup step done", "step", step.name, "unit", step.unit, "completed_at", completedAt)
		results = append(results, stepResult{name: step.name, completedAt: completedAt})
	}
	return results, nil
}

// logULANotApplied says that the ULA of the call ends here: the cluster uses
// the addresses the operating system configures, the same on every machine.
//
// To apply it, two things are missing:
//
//   - the division of the /48 into the node address, the pod range and the
//     Service range, which the specification leaves open ("not yet set");
//   - with it, units that take these addresses. The operating system fixes them
//     under fdee:7e57:: in kubeadm.yaml, in 20-node0.network and in the
//     configuration of the CNI.
func logULANotApplied(ula netip.Prefix) {
	slog.Warn("the ULA is not applied yet, the cluster uses the addresses the operating system configures", "ula", ula)
}

// resumeCluster brings what an earlier boot left of the cluster back up before
// kubeadm-init.service starts. That unit asks the kube-apiserver whether
// kubeadm init has finished, and runs it when the answer is not yes: for a new
// cluster, and to finish one that was interrupted.
//
// The running system decides how long to wait: a kubelet that kubeadm has not
// configured yet does not keep running, so then there is no kube-apiserver to
// wait for. kubeadm init keeps the keys and the data of a cluster it finds, so
// it is also what follows when the kube-apiserver does not come back.
func resumeCluster(ctx context.Context, machine *Machine) error {
	if err := waitFor(ctx, machineTimeout, func(ctx context.Context) (bool, error) {
		err := machine.answers(ctx)
		return err == nil, err
	}); err != nil {
		return fmt.Errorf("the systemd of the machine does not answer: %w", err)
	}
	_, err := machine.StartUnit(ctx, kubeletUnit)
	if err == nil {
		err = waitFor(ctx, apiServerTimeout, func(ctx context.Context) (bool, error) {
			_, err := machine.kubectl(ctx, "get", "--raw=/readyz")
			if err == nil {
				return true, nil
			}
			kubelet, stateErr := machine.state(ctx, kubeletUnit)
			if stateErr == nil && kubelet["ActiveState"] != "active" {
				return true, errors.New("the kubelet does not keep running")
			}
			return false, err
		})
	}
	if ctx.Err() != nil {
		return ctx.Err()
	}
	if err != nil {
		slog.Info("no kube-apiserver runs, kubeadm sets up the cluster or finishes it", "reason", err)
	}
	return nil
}

// waitFor asks until the answer is final and returns its error. After the
// timeout it returns the last error.
func waitFor(ctx context.Context, timeout time.Duration, ask func(context.Context) (final bool, err error)) error {
	deadline := time.Now().Add(timeout)
	for {
		final, err := ask(ctx)
		if final {
			return err
		}
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if !time.Now().Add(askInterval).Before(deadline) {
			return fmt.Errorf("after %s: %w", timeout, err)
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(askInterval):
		}
	}
}
