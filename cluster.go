// SPDX-License-Identifier: GPL-2.0-only
//
// Copyright (C) 2026 Sovereignite contributors

package drydock

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"strings"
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

// addressCheck names the check after the last step in errors and in the status.
const addressCheck = "addresses"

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
	begin(addressCheck)
	if err := checkAddresses(ctx, machine, ula); err != nil {
		return nil, fmt.Errorf("%s: %w", addressCheck, err)
	}
	return results, nil
}

// resumeCluster brings a cluster from an earlier boot back up before
// kubeadm-init.service starts. That unit asks the kube-apiserver whether there
// is a cluster, and runs kubeadm init only when nothing answers.
//
// The running system decides it: the kubelet cannot run before kubeadm has
// configured it, so a kubelet that does not start means there is no cluster to
// wait for. If it does not start for another reason, kubeadm init refuses to
// touch the existing cluster and that is the error of the step.
func resumeCluster(ctx context.Context, machine *Machine) error {
	if err := waitFor(ctx, machineTimeout, machine.answers); err != nil {
		return fmt.Errorf("the systemd of the machine does not answer: %w", err)
	}
	if _, err := machine.StartUnit(ctx, kubeletUnit); err != nil {
		if ctx.Err() != nil {
			return err
		}
		slog.Info("the kubelet does not run, so there is no cluster to bring back", "reason", err)
		return nil
	}
	if err := waitFor(ctx, apiServerTimeout, func(ctx context.Context) error {
		_, err := machine.kubectl(ctx, "get", "--raw=/readyz")
		return err
	}); err != nil {
		return fmt.Errorf("the kubelet runs, but the kube-apiserver is not ready: %w", err)
	}
	return nil
}

// waitFor asks until there is no error. After the timeout it returns the last
// error.
func waitFor(ctx context.Context, timeout time.Duration, ask func(context.Context) error) error {
	deadline := time.Now().Add(timeout)
	for {
		err := ask(ctx)
		if err == nil {
			return nil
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

// errForeignAddresses means the cluster works with addresses that are not the
// machine's own.
var errForeignAddresses = errors.New("the cluster does not use the machine's own addresses")

// checkAddresses asks the cluster for its node, pod and Service addresses and
// returns an error unless all of them are in the machine's ULA.
//
// This is where the ULA of the call ends today, so on a newly set up cluster
// the check fails. Missing are:
//
//   - the division of the /48 into the node address, the pod range and the
//     Service range, which the specification leaves open ("not yet set");
//   - with it, units that take these addresses. The operating system fixes them
//     under fdee:7e57:: for every machine, in kubeadm.yaml, in 20-node0.network
//     and in the configuration of the CNI.
func checkAddresses(ctx context.Context, machine *Machine, ula netip.Prefix) error {
	output, err := machine.kubectl(ctx, "get", "nodes,servicecidrs", "--output=json")
	if err != nil {
		return fmt.Errorf("ask the cluster: %w", err)
	}
	addresses, err := parseAddresses(output)
	if err != nil {
		return fmt.Errorf("ask the cluster: %w", err)
	}
	var foreign []string
	for _, address := range addresses {
		if !ula.Contains(address.prefix.Addr()) || address.prefix.Bits() < ula.Bits() {
			foreign = append(foreign, address.use+" "+address.prefix.String())
		}
	}
	if len(foreign) != 0 {
		return fmt.Errorf(
			"%w: %s not in %s; the division of the /48 is not set, so the cluster cannot be given addresses from it",
			errForeignAddresses,
			strings.Join(foreign, ", "),
			ula,
		)
	}
	return nil
}

type clusterAddress struct {
	use    string
	prefix netip.Prefix
}

// parseAddresses reads the addresses from a kubectl list of Nodes and
// ServiceCIDRs. Each of the three uses must be there.
func parseAddresses(output string) ([]clusterAddress, error) {
	var list struct {
		Items []struct {
			Kind string `json:"kind"`
			Spec struct {
				PodCIDRs []string `json:"podCIDRs"`
				CIDRs    []string `json:"cidrs"`
			} `json:"spec"`
			Status struct {
				Addresses []struct {
					Type    string `json:"type"`
					Address string `json:"address"`
				} `json:"addresses"`
			} `json:"status"`
		} `json:"items"`
	}
	if err := json.Unmarshal([]byte(output), &list); err != nil {
		return nil, err
	}
	const node, pods, services = "node address", "pod range", "Service range"
	var nodes, podRanges, serviceRanges []string
	for _, item := range list.Items {
		switch item.Kind {
		case "Node":
			for _, address := range item.Status.Addresses {
				if address.Type == "InternalIP" {
					nodes = append(nodes, address.Address)
				}
			}
			podRanges = append(podRanges, item.Spec.PodCIDRs...)
		case "ServiceCIDR":
			serviceRanges = append(serviceRanges, item.Spec.CIDRs...)
		}
	}
	var addresses []clusterAddress
	for _, value := range nodes {
		address, err := netip.ParseAddr(value)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", node, err)
		}
		addresses = append(addresses, clusterAddress{node, netip.PrefixFrom(address, address.BitLen())})
	}
	if len(nodes) == 0 {
		return nil, errors.New("the cluster has no " + node)
	}
	for _, ranges := range []struct {
		use    string
		values []string
	}{{pods, podRanges}, {services, serviceRanges}} {
		if len(ranges.values) == 0 {
			return nil, errors.New("the cluster has no " + ranges.use)
		}
		for _, value := range ranges.values {
			prefix, err := netip.ParsePrefix(value)
			if err != nil {
				return nil, fmt.Errorf("%s: %w", ranges.use, err)
			}
			addresses = append(addresses, clusterAddress{ranges.use, prefix})
		}
	}
	return addresses, nil
}
