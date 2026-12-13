// SPDX-License-Identifier: GPL-2.0-only
//
// Copyright (C) 2026 Sovereignite contributors

package drydock

import (
	"context"
	"fmt"
	"log/slog"
	"net/netip"
	"time"
)

// cniUnit installs the cluster's network. It is the only thing in drydock that
// depends on which CNI the cluster uses; the CNI is not decided, and this is the
// unit the operating system ships today.
const cniUnit = "cilium-install.service"

// step is one step of the cluster setup: a unit of the Kubernetes machine.
//
// A step can be interrupted at any point and is started again by the next call.
// When only drydock stopped, the start job went on in the machine, and starting
// the unit again joins it or finds it done. When the machine stopped, the unit
// runs from its beginning and finishes what is there; kubeadm-init.service
// starts the kubelet and waits for the kube-apiserver itself. drydock keeps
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
			if err := waitForMachine(ctx, machine); err != nil {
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
