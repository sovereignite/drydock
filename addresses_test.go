// SPDX-License-Identifier: GPL-2.0-only
//
// Copyright (C) 2026 Sovereignite contributors

package drydock

import (
	"net/netip"
	"reflect"
	"testing"
)

func TestDivideULA(t *testing.T) {
	t.Parallel()

	for ula, want := range map[string][]string{
		"fd18:4f1c:14d::/48": {
			"CLUSTER_NODE_ADDRESS=fd18:4f1c:14d::1",
			"CLUSTER_POD_RANGE=fd18:4f1c:14d:100::/56",
			"CLUSTER_SERVICE_RANGE=fd18:4f1c:14d:200::/112",
		},
		"fd00::/48": {
			"CLUSTER_NODE_ADDRESS=fd00::1",
			"CLUSTER_POD_RANGE=fd00:0:0:100::/56",
			"CLUSTER_SERVICE_RANGE=fd00:0:0:200::/112",
		},
	} {
		addresses := divideULA(netip.MustParsePrefix(ula))
		if got := addresses.environment(); !reflect.DeepEqual(got, want) {
			t.Errorf("%s: %q, want %q", ula, got, want)
		}
		for _, prefix := range []netip.Prefix{addresses.pods, addresses.services} {
			if prefix != prefix.Masked() {
				t.Errorf("%s: %s is not the start of a range", ula, prefix)
			}
			if !netip.MustParsePrefix(ula).Contains(prefix.Addr()) || prefix.Contains(addresses.node) {
				t.Errorf("%s: %s is outside it or has the node's address", ula, prefix)
			}
		}
		if addresses.pods.Overlaps(addresses.services) {
			t.Errorf("%s: %s and %s overlap", ula, addresses.pods, addresses.services)
		}
	}
}
