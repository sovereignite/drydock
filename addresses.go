// SPDX-License-Identifier: GPL-2.0-only
//
// Copyright (C) 2026 Sovereignite contributors

package drydock

import "net/netip"

// clusterAddresses are the cluster's addresses. All of them are in the machine's
// own /48.
type clusterAddresses struct {
	node     netip.Addr
	pods     netip.Prefix
	services netip.Prefix
}

// divideULA divides the machine's /48. The fourth group of an address says what
// it belongs to: 0 the node, 100 the pods, 200 the Services.
//
// The pods have a /56, from which Kubernetes gives the node a /64. The ranges
// therefore start at 100 and 200: a /56 at 1 or 2 is the one that starts at 0.
func divideULA(ula netip.Prefix) clusterAddresses {
	at := func(group, host byte) netip.Addr {
		address := ula.Addr().As16()
		address[6], address[15] = group, host
		return netip.AddrFrom16(address)
	}
	return clusterAddresses{
		node:     at(0, 1),
		pods:     netip.PrefixFrom(at(1, 0), 56),
		services: netip.PrefixFrom(at(2, 0), 112),
	}
}

// environment returns the variables the units of the machine read the addresses
// from.
func (a clusterAddresses) environment() []string {
	return []string{
		"CLUSTER_NODE_ADDRESS=" + a.node.String(),
		"CLUSTER_POD_RANGE=" + a.pods.String(),
		"CLUSTER_SERVICE_RANGE=" + a.services.String(),
	}
}
