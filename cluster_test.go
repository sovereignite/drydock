// SPDX-License-Identifier: GPL-2.0-only
//
// Copyright (C) 2026 Sovereignite contributors

package drydock

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"reflect"
	"slices"
	"strings"
	"testing"
	"testing/synctest"
	"time"
)

const (
	testULA = "fd18:4f1c:14d::/48"

	ownAddresses = `{"kind":"List","items":[
		{"kind":"Node","spec":{"podCIDRs":["fd18:4f1c:14d:100::/64"]},
		 "status":{"addresses":[{"type":"InternalIP","address":"fd18:4f1c:14d::1"},
		                        {"type":"Hostname","address":"node"}]}},
		{"kind":"ServiceCIDR","spec":{"cidrs":["fd18:4f1c:14d:2::/112"]}}]}`
	fixedAddresses = `{"kind":"List","items":[
		{"kind":"Node","spec":{"podCIDRs":["fdee:7e57:1::/64"]},
		 "status":{"addresses":[{"type":"InternalIP","address":"fdee:7e57::1"}]}},
		{"kind":"ServiceCIDR","spec":{"cidrs":["fdee:7e57:2::/112"]}}]}`
)

// fakeCluster answers the programs of a Machine the way the units of the
// operating system behave.
type fakeCluster struct {
	// exists means kubeadm has configured the kubelet in an earlier boot.
	exists bool
	// machineAfter and apiAfter are the asks without an answer before one.
	machineAfter, apiAfter int
	// failing is the error of a unit's start.
	failing   map[string]error
	addresses string

	started []string
	asks    int
}

var (
	errNoBus      = errors.New("exit status 1: Failed to connect to system scope bus")
	errNoConfig   = errors.New("exit status 1: Job for kubelet.service failed")
	errAPIRefused = errors.New("exit status 1: The connection to the server was refused")
)

func (f *fakeCluster) machine() *Machine {
	machine := NewMachine("kubernetes")
	machine.run = f.run
	return machine
}

func (f *fakeCluster) run(ctx context.Context, program string, arguments ...string) (string, error) {
	if err := ctx.Err(); err != nil {
		return "", err
	}
	if !slices.Contains(arguments, "--machine=kubernetes") {
		return "", fmt.Errorf("%s %q does not go to the machine", program, arguments)
	}
	last := arguments[len(arguments)-1]
	switch {
	case program == journalctl:
		return "journal of " + last + "\n", nil
	case program == systemdRun && last == "--raw=/readyz":
		f.asks++
		if f.apiAfter--; f.apiAfter >= 0 {
			return "", errAPIRefused
		}
		return "ok", nil
	case program == systemdRun:
		return f.addresses, nil
	case last == "--property=Version":
		f.asks++
		if f.machineAfter--; f.machineAfter >= 0 {
			return "", errNoBus
		}
		return "Version=261.4\n", nil
	case arguments[1] == "start":
		f.started = append(f.started, last)
		if err := f.failing[last]; err != nil {
			return "", err
		}
		if last == kubeletUnit && !f.exists {
			return "", errNoConfig
		}
		return "", nil
	case arguments[1] == "show":
		return fmt.Sprintf(
			"ActiveState=active\nActiveEnterTimestamp=@%d\nConditionResult=yes\nResult=success\n",
			1797000000+len(f.started),
		), nil
	}
	return "", fmt.Errorf("unexpected command %s %q", program, arguments)
}

func (f *fakeCluster) setUp(ctx context.Context) ([]stepResult, []string, error) {
	var begun []string
	results, err := setUpCluster(ctx, f.machine(), netip.MustParsePrefix(testULA), func(name string) {
		begun = append(begun, name)
	})
	return results, begun, err
}

var allUnits = []string{
	"kubelet.service",
	"kubeadm-init.service",
	cniUnit,
	"gateway-api-install.service",
	"istio-install.service",
}

func TestSetUpClusterReturnsTheResultOfEachStep(t *testing.T) {
	t.Parallel()

	for name, exists := range map[string]bool{"first boot": false, "later boot": true} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				cluster := &fakeCluster{exists: exists, machineAfter: 3, apiAfter: 20, addresses: ownAddresses}
				results, begun, err := cluster.setUp(t.Context())
				if err != nil {
					t.Fatal(err)
				}
				if !reflect.DeepEqual(cluster.started, allUnits) {
					t.Errorf("started %q, want %q", cluster.started, allUnits)
				}
				// On the first boot nothing waits for a kube-apiserver.
				wantAsks := 4
				if exists {
					wantAsks += 21
				}
				if cluster.asks != wantAsks {
					t.Errorf("asked %d times, want %d", cluster.asks, wantAsks)
				}
				want := []stepResult{
					{"kubeadm", time.Unix(1797000002, 0)},
					{"cni", time.Unix(1797000003, 0)},
					{"gateway-api", time.Unix(1797000004, 0)},
					{"istio", time.Unix(1797000005, 0)},
				}
				if !reflect.DeepEqual(results, want) {
					t.Errorf("results = %v, want %v", results, want)
				}
				if want := []string{"kubeadm", "cni", "gateway-api", "istio", "addresses"}; !reflect.DeepEqual(begun, want) {
					t.Errorf("begun = %q, want %q", begun, want)
				}
			})
		})
	}
}

func TestSetUpClusterStopsAtTheStepThatFails(t *testing.T) {
	t.Parallel()

	for index, step := range steps {
		t.Run(step.name, func(t *testing.T) {
			t.Parallel()

			unitError := errors.New("exit status 1: Job for " + step.unit + " failed")
			cluster := &fakeCluster{
				failing:   map[string]error{step.unit: unitError},
				addresses: ownAddresses,
			}
			results, _, err := cluster.setUp(t.Context())
			if !errors.Is(err, unitError) || results != nil {
				t.Fatalf("setUpCluster() = %v, %v", results, err)
			}
			if !strings.HasPrefix(err.Error(), step.name+": "+step.unit+": ") ||
				!strings.Contains(err.Error(), "journal of ") {
				t.Errorf("error = %q", err)
			}
			if want := allUnits[:index+2]; !reflect.DeepEqual(cluster.started, want) {
				t.Errorf("started %q, want %q", cluster.started, want)
			}
		})
	}
}

func TestSetUpClusterReturnsTheLastErrorAfterATimeout(t *testing.T) {
	t.Parallel()

	tests := map[string]struct {
		cluster *fakeCluster
		timeout time.Duration
		want    error
		started []string
	}{
		"the machine does not answer": {
			cluster: &fakeCluster{machineAfter: 1000},
			timeout: machineTimeout,
			want:    errNoBus,
		},
		// kubeadm init must not start next to a kubelet that has a cluster.
		"the kube-apiserver does not come back": {
			cluster: &fakeCluster{exists: true, apiAfter: 1000},
			timeout: apiServerTimeout,
			want:    errAPIRefused,
			started: []string{kubeletUnit},
		},
	}
	for name, test := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				begin := time.Now()
				_, _, err := test.cluster.setUp(t.Context())
				if !errors.Is(err, test.want) || !strings.HasPrefix(err.Error(), "kubeadm: ") {
					t.Fatalf("setUpCluster() = %v", err)
				}
				if waited := time.Since(begin); waited > test.timeout || waited < test.timeout-2*askInterval {
					t.Errorf("waited %s, want about %s", waited, test.timeout)
				}
				if !reflect.DeepEqual(test.cluster.started, test.started) {
					t.Errorf("started %q, want %q", test.cluster.started, test.started)
				}
			})
		})
	}
}

func TestSetUpClusterEndsWithItsContext(t *testing.T) {
	t.Parallel()

	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
		defer cancel()
		cluster := &fakeCluster{exists: true, apiAfter: 1000}
		if _, _, err := cluster.setUp(ctx); !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("setUpCluster() = %v, want context.DeadlineExceeded", err)
		}
	})
}

func TestSetUpClusterRejectsAddressesThatAreNotTheMachines(t *testing.T) {
	t.Parallel()

	cluster := &fakeCluster{addresses: fixedAddresses}
	results, _, err := cluster.setUp(t.Context())
	if !errors.Is(err, errForeignAddresses) || results != nil {
		t.Fatalf("setUpCluster() = %v, %v", results, err)
	}
	for _, want := range []string{
		"node address fdee:7e57::1/128", "pod range fdee:7e57:1::/64",
		"Service range fdee:7e57:2::/112", testULA,
	} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("error = %q, want %q in it", err, want)
		}
	}
	if !reflect.DeepEqual(cluster.started, allUnits) {
		t.Errorf("started %q, want %q", cluster.started, allUnits)
	}
}

func TestParseAddressesNeedsEveryKindOfAddress(t *testing.T) {
	t.Parallel()

	for name, output := range map[string]string{
		"no JSON":         "error",
		"nothing":         `{"items":[]}`,
		"no node address": strings.Replace(ownAddresses, "InternalIP", "ExternalIP", 1),
		"no pod range":    strings.Replace(ownAddresses, "podCIDRs", "none", 1),
		"no Services":     strings.Replace(ownAddresses, `"ServiceCIDR"`, `"Other"`, 1),
		"bad address":     strings.Replace(ownAddresses, "fd18:4f1c:14d::1", "node", 1),
		"bad range":       strings.Replace(ownAddresses, "14d:2::/112", "14d:2::", 1),
	} {
		if addresses, err := parseAddresses(output); err == nil {
			t.Errorf("%s: parseAddresses() = %v, want an error", name, addresses)
		}
	}
}
