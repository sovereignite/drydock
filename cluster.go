// SPDX-License-Identifier: GPL-2.0-only
//
// Copyright (C) 2026 Sovereignite contributors

package drydock

import (
	"context"
	"fmt"
	"log/slog"
	"time"
)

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
	// again runs the unit on every call, also when it is active.
	again bool
}

var steps = [...]step{
	// The unit compares the addresses with those of a cluster that is there. It
	// runs on every call because a call can come with other addresses.
	{name: "addresses", unit: "cluster-addresses.service", again: true},
	{name: "kubeadm", unit: "kubeadm-init.service"},
	{name: "cni", unit: "cilium-install.service"},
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

// setUpCluster gives the machine the cluster's addresses, runs every step in
// order and returns their results. The first error ends it and names its step.
// begin is called with the name of each step before it starts.
func setUpCluster(
	ctx context.Context,
	machine *Machine,
	addresses clusterAddresses,
	begin func(name string),
) ([]stepResult, error) {
	results := make([]stepResult, 0, len(steps))
	for index, step := range steps {
		begin(step.name)
		if index == 0 {
			if err := prepareMachine(ctx, machine, addresses); err != nil {
				return nil, fmt.Errorf("%s: %w", step.name, err)
			}
		}
		start := machine.StartUnit
		if step.again {
			start = machine.RestartUnit
		}
		completedAt, err := start(ctx, step.unit)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", step.name, err)
		}
		slog.Info("cluster setup step done", "step", step.name, "unit", step.unit, "completed_at", completedAt)
		results = append(results, stepResult{name: step.name, completedAt: completedAt})
	}
	return results, nil
}

// prepareMachine waits for the machine and gives its units the addresses. They
// are gone when the machine stops, so every call gives them again.
func prepareMachine(ctx context.Context, machine *Machine, addresses clusterAddresses) error {
	if err := waitForMachine(ctx, machine); err != nil {
		return err
	}
	return machine.setEnvironment(ctx, addresses.environment()...)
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
