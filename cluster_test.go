// SPDX-License-Identifier: GPL-2.0-only
//
// Copyright (C) 2026 Sovereignite contributors

package drydock

import (
	"context"
	"encoding/pem"
	"errors"
	"fmt"
	"net/netip"
	"reflect"
	"slices"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	pb "github.com/sovereignite/signal/v1"
)

const (
	testULA        = "fd18:4f1c:14d::/48"
	testName       = "k51qzi5uqu5dh9ihj4p2v5sl3hxvv27ryx2w0xrsv6jmmqi91t9xp8p9kaipc2"
	addressesUnit  = "cluster-addresses.service"
	kubeadmUnit    = "kubeadm-init.service"
	cniUnit        = "cilium-install.service"
	meshCAProgram  = "sovereignite-drydock mesh-ca"
	gatewayUnit    = "gateway-api-install.service"
	istioUnit      = "istio-install.service"
	networkDNSUnit = "network-dns-install.service"
	ipfsUnit       = "ipfs-install.service"
	wireguardUnit  = "wireguard-install.service"
	// unitAPIServerTimeout is how long kubeadm-init.service waits for the
	// kube-apiserver.
	unitAPIServerTimeout = 4 * time.Minute
)

var (
	errNoBus       = errors.New("exit status 1: Failed to connect to system scope bus")
	errNoAPIServer = errors.New("exit status 1: Job for kubeadm-init.service failed")
	errAddresses   = errors.New("exit status 1: Job for cluster-addresses.service failed")
)

// fakeMachine answers the programs of a Machine as the units of the operating
// system do. Its work is done in stages, and it can stop after any of them.
type fakeMachine struct {
	// What /var/lib/cluster keeps when the machine stops: the stages that are
	// done, by unit. Every unit of a step starts again at its first stage.
	done map[string]int
	// cluster is the environment kubeadm made the cluster with.
	cluster []string
	// What the machine's systemd knows until the machine stops.
	active      map[string]time.Time
	environment []string

	// stopAfter interrupts the unit after that many stages, once.
	stopUnit  string
	stopAfter int
	// stopped is called at that point.
	stopped func()

	// silent is the asks without an answer after a boot.
	silent int
	// apiLate is how long kubeadm-init.service has to wait for the
	// kube-apiserver of a cluster that is there.
	apiLate time.Duration
	// broken is the error of a unit's start.
	broken map[string]error

	boots   int
	asks    int
	started []string
	ran     []string
}

// The stages of kubeadm-init.service. The kubelet starts with the machine; from
// kubeletConfigured on it keeps running and starts the kube-apiserver.
const (
	manifestsWritten  = 1
	kubeletConfigured = 2
	initFinished      = 3
	kubeadmUnitDone   = 4
)

var stages = map[string]int{
	addressesUnit:  1,
	kubeadmUnit:    kubeadmUnitDone,
	cniUnit:        2,
	gatewayUnit:    2,
	meshCAProgram:  2,
	istioUnit:      2,
	networkDNSUnit: 2,
	ipfsUnit:       2,
	wireguardUnit:  3,
}

func newFakeMachine() *fakeMachine {
	return &fakeMachine{done: map[string]int{}, active: map[string]time.Time{}}
}

func (f *fakeMachine) machine() *Machine {
	machine := NewMachine("kubernetes")
	machine.run, machine.ask = f.run, f.ask
	return machine
}

func (f *fakeMachine) boot() {
	f.boots++
	f.active = map[string]time.Time{}
	f.environment = nil
	delete(f.done, addressesUnit)
	f.asks = 0
	f.started, f.ran = nil, nil
}

func (f *fakeMachine) run(ctx context.Context, program string, arguments ...string) (string, error) {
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
	case program == systemctl && last == "--property=Version":
		f.asks++
		if f.asks <= f.silent {
			return "", errNoBus
		}
		return "Version=261.4\n", nil
	case program == systemctl && arguments[1] == "set-environment":
		f.environment = arguments[2:]
		return "", nil
	case program == systemctl && (arguments[1] == "start" || arguments[1] == "restart"):
		f.started = append(f.started, last)
		if arguments[1] == "restart" {
			delete(f.active, last)
		}
		return "", f.start(ctx, last)
	case program == systemctl && arguments[1] == "show":
		if since := f.active[last]; !since.IsZero() {
			return fmt.Sprintf("ActiveState=active\nActiveEnterTimestamp=@%d\n", since.Unix()), nil
		}
		return "ActiveState=activating\nConditionResult=yes\nResult=exit-code\n", nil
	}
	return "", fmt.Errorf("unexpected command %s %q", program, arguments)
}

// ask is drydock's own program in the machine. It asks for a signature unless the
// mesh has its CA. It does not survive drydock: its standard input ends.
func (f *fakeMachine) ask(ctx context.Context, answer answerFunc, program string, arguments ...string) error {
	if program != systemdRun || !slices.Contains(arguments, "--machine=kubernetes") ||
		!slices.Equal(arguments[len(arguments)-2:], []string{"/usr/bin/sovereignite-drydock", "mesh-ca"}) {
		return fmt.Errorf("unexpected command %s %q", program, arguments)
	}
	f.started = append(f.started, meshCAProgram)
	if err := f.broken[meshCAProgram]; err != nil {
		return err
	}
	if f.done[kubeadmUnit] != kubeadmUnitDone {
		return errors.New("exit status 1: no cluster for " + meshCAProgram)
	}
	if f.done[meshCAProgram] != stages[meshCAProgram] {
		f.ran = append(f.ran, meshCAProgram)
		if err := f.interrupt(meshCAProgram, 0); err != nil {
			return err
		}
		certificates, err := answer(ctx, &pem.Block{Bytes: []byte("request")})
		if err != nil {
			return err
		}
		if string(certificates) != string(encodeCertificate([]byte("signed request"))) {
			return fmt.Errorf("the mesh CA got %q", certificates)
		}
		if err := f.interrupt(meshCAProgram, 1); err != nil {
			return err
		}
		if err := ctx.Err(); err != nil {
			return err
		}
		f.done[meshCAProgram] = stages[meshCAProgram]
	}
	f.active[meshCAProgram] = time.Now()
	return nil
}

// interrupt stops drydock or the machine if this is the stage for it.
func (f *fakeMachine) interrupt(unit string, stage int) error {
	if unit != f.stopUnit || stage != f.stopAfter {
		return nil
	}
	f.stopUnit = ""
	boots := f.boots
	f.stopped()
	if f.boots != boots {
		return errNoBus
	}
	return nil
}

// signMesh is admiralty.
func signMesh(ctx context.Context, request []byte) ([][]byte, error) {
	return [][]byte{append([]byte("signed "), request...)}, ctx.Err()
}

func (f *fakeMachine) start(ctx context.Context, unit string) error {
	if err := f.broken[unit]; err != nil {
		return err
	}
	if !f.active[unit].IsZero() {
		return nil
	}
	if _, known := stages[unit]; !known {
		return errors.New("exit status 5: Unit " + unit + " not found")
	}
	switch {
	case unit == addressesUnit:
		if f.cluster != nil && !slices.Equal(f.cluster, f.environment) {
			return errAddresses
		}
	case f.done[addressesUnit] == 0:
		return errors.New("exit status 1: the node has no address for " + unit)
	case unit != kubeadmUnit && f.done[kubeadmUnit] != kubeadmUnitDone:
		return errors.New("exit status 1: no cluster for " + unit)
	case unit == istioUnit && f.done[meshCAProgram] == 0:
		return errors.New("exit status 1: the mesh has no CA")
	}
	if unit == kubeadmUnit && f.done[unit] >= kubeletConfigured {
		time.Sleep(min(f.apiLate, unitAPIServerTimeout))
		if f.apiLate > unitAPIServerTimeout {
			return errNoAPIServer
		}
	}
	stage := 0
	if unit == kubeadmUnit && f.done[unit] >= initFinished {
		stage = initFinished
	} else {
		f.ran = append(f.ran, unit)
	}
	for ; stage < stages[unit]; stage++ {
		if err := f.interrupt(unit, stage); err != nil {
			return err
		}
		f.done[unit] = max(f.done[unit], stage+1)
		if unit == kubeadmUnit {
			f.cluster = f.environment
		}
	}
	f.active[unit] = time.Now()
	return ctx.Err()
}

// setUp returns the steps that completed.
func (f *fakeMachine) setUp(ctx context.Context) ([]*pb.BootstrapStep, error) {
	return f.setUpWith(ctx, testULA)
}

func (f *fakeMachine) setUpWith(ctx context.Context, ula string) ([]*pb.BootstrapStep, error) {
	cluster := &cluster{
		machine:     f.machine(),
		addresses:   divideULA(netip.MustParsePrefix(ula)),
		trustDomain: testName,
		signMesh:    signMesh,
	}
	var completed []*pb.BootstrapStep
	err := cluster.setUp(ctx, func(step *pb.BootstrapStep) {
		if step.GetState() == pb.BootstrapState_BOOTSTRAP_STATE_COMPLETE {
			completed = append(completed, step)
		}
	})
	return completed, err
}

// stepUnits are what each step starts in the machine.
func stepUnits() []string {
	return []string{
		addressesUnit, kubeadmUnit, cniUnit, gatewayUnit, meshCAProgram, istioUnit, networkDNSUnit, ipfsUnit,
		wireguardUnit,
	}
}

// checkSetUp checks that a call set up the whole cluster.
func checkSetUp(t *testing.T, machine *fakeMachine, results []*pb.BootstrapStep, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
	if len(results) != len(steps) {
		t.Fatalf("results = %v", results)
	}
	for index, step := range steps {
		since := machine.active[stepUnits()[index]]
		if results[index].GetName() != step.name || results[index].GetCompletedAt().GetSeconds() != since.Unix() {
			t.Errorf("result %d = %v, want %s at %s", index, results[index], step.name, since)
		}
	}
	if !reflect.DeepEqual(machine.done, stages) {
		t.Errorf("done = %v, want %v", machine.done, stages)
	}
}

func TestSetUpOnEveryBoot(t *testing.T) {
	t.Parallel()

	synctest.Test(t, func(t *testing.T) {
		machine := newFakeMachine()
		machine.silent = 3

		begin := time.Now()
		results, err := machine.setUp(t.Context())
		checkSetUp(t, machine, results, err)
		if !reflect.DeepEqual(machine.started, stepUnits()) {
			t.Errorf("started %q, want %q", machine.started, stepUnits())
		}
		if waited := time.Since(begin); waited != 3*askInterval {
			t.Errorf("waited %s, want %s", waited, 3*askInterval)
		}

		results, err = machine.setUp(t.Context())
		checkSetUp(t, machine, results, err)
		if want := append(stepUnits(), addressesUnit); !reflect.DeepEqual(machine.ran, want) {
			t.Errorf("after a second call ran %q, want %q", machine.ran, want)
		}

		machine.boot()
		results, err = machine.setUp(t.Context())
		checkSetUp(t, machine, results, err)
		if want := slices.DeleteFunc(stepUnits(), func(unit string) bool {
			return unit == kubeadmUnit || unit == meshCAProgram
		}); !reflect.DeepEqual(machine.ran, want) {
			t.Errorf("after a boot ran %q, want %q without kubeadm init and a new mesh CA", machine.ran, want)
		}
	})
}

// Every step is interrupted before its first stage and after each of them, once
// because drydock stops and once because the machine stops.
func TestSetUpFinishesAnInterruptedStep(t *testing.T) {
	t.Parallel()

	for index, step := range steps {
		unit := stepUnits()[index]
		for stage := range stages[unit] {
			t.Run(fmt.Sprintf("%s/%d/drydock stops", step.name, stage), func(t *testing.T) {
				t.Parallel()
				synctest.Test(t, func(t *testing.T) {
					ctx, cancel := context.WithCancel(t.Context())
					machine := newFakeMachine()
					// The start job goes on in the machine.
					machine.stopUnit, machine.stopAfter, machine.stopped = unit, stage, cancel
					if _, err := machine.setUp(ctx); !errors.Is(err, context.Canceled) ||
						!strings.HasPrefix(err.Error(), step.name+": ") {
						t.Fatalf("setUp() = %v", err)
					}
					results, err := machine.setUp(t.Context())
					checkSetUp(t, machine, results, err)
					// The mesh CA's program ends with drydock.
					again := func(unit string) bool { return unit == addressesUnit || unit == meshCAProgram }
					ran := slices.DeleteFunc(machine.ran, again)
					if want := slices.DeleteFunc(stepUnits(), again); !reflect.DeepEqual(ran, want) {
						t.Errorf("ran %q, want each unit once", ran)
					}
				})
			})
			t.Run(fmt.Sprintf("%s/%d/the machine stops", step.name, stage), func(t *testing.T) {
				t.Parallel()
				synctest.Test(t, func(t *testing.T) {
					machine := newFakeMachine()
					machine.silent, machine.apiLate = 2, 10*time.Second
					machine.stopUnit, machine.stopAfter, machine.stopped = unit, stage, machine.boot
					if _, err := machine.setUp(t.Context()); !errors.Is(err, errNoBus) ||
						!strings.HasPrefix(err.Error(), step.name+": ") {
						t.Fatalf("setUp() = %v", err)
					}
					results, err := machine.setUp(t.Context())
					checkSetUp(t, machine, results, err)
					// kubeadm init runs again only if it had not finished.
					if again, want := slices.Contains(machine.ran, kubeadmUnit),
						unit == addressesUnit || unit == kubeadmUnit && stage < initFinished; again != want {
						t.Errorf("kubeadm init ran again: %t, want %t", again, want)
					}
				})
			})
		}
	}
}

func TestSetUpStopsAtTheStepThatFails(t *testing.T) {
	t.Parallel()

	for index, step := range steps {
		t.Run(step.name, func(t *testing.T) {
			t.Parallel()

			unit := stepUnits()[index]
			unitError := errors.New("exit status 1: " + unit + " failed")
			machine := newFakeMachine()
			machine.broken = map[string]error{unit: unitError}
			results, err := machine.setUp(t.Context())
			if !errors.Is(err, unitError) || len(results) != index {
				t.Fatalf("setUp() = %v, %v", results, err)
			}
			if want := step.name + ": " + unit + ": "; unit != meshCAProgram &&
				(!strings.HasPrefix(err.Error(), want) || !strings.Contains(err.Error(), "journal of ")) ||
				!strings.HasPrefix(err.Error(), step.name+": ") {
				t.Errorf("error = %q", err)
			}
			if want := stepUnits()[:index+1]; !reflect.DeepEqual(machine.started, want) {
				t.Errorf("started %q, want %q", machine.started, want)
			}
		})
	}
}

func TestSetUpReturnsTheErrorOfAMachineThatDoesNotAnswer(t *testing.T) {
	t.Parallel()

	synctest.Test(t, func(t *testing.T) {
		machine := newFakeMachine()
		machine.silent = 1000
		begin := time.Now()
		_, err := machine.setUp(t.Context())
		if !errors.Is(err, errNoBus) || !strings.HasPrefix(err.Error(), "addresses: ") {
			t.Fatalf("setUp() = %v", err)
		}
		if waited := time.Since(begin); waited > machineTimeout || waited < machineTimeout-2*askInterval {
			t.Errorf("waited %s, want about %s", waited, machineTimeout)
		}
		if len(machine.started) != 0 {
			t.Errorf("started %q", machine.started)
		}
	})
}

// kubeadm-init.service waits for the kube-apiserver. drydock starts it at once,
// adds no wait of its own and returns the error of the unit.
func TestSetUpLeavesTheWaitForTheAPIServerToKubeadmInit(t *testing.T) {
	t.Parallel()

	t.Run("it comes late", func(t *testing.T) {
		t.Parallel()
		synctest.Test(t, func(t *testing.T) {
			machine := newFakeMachine()
			machine.done[kubeadmUnit] = kubeadmUnitDone
			machine.apiLate = 90 * time.Second
			begin := time.Now()
			results, err := machine.setUp(t.Context())
			checkSetUp(t, machine, results, err)
			if waited := time.Since(begin); waited != machine.apiLate {
				t.Errorf("waited %s, want %s", waited, machine.apiLate)
			}
			if !reflect.DeepEqual(machine.started, stepUnits()) {
				t.Errorf("started %q, want %q", machine.started, stepUnits())
			}
		})
	})
	t.Run("it does not come", func(t *testing.T) {
		t.Parallel()
		synctest.Test(t, func(t *testing.T) {
			machine := newFakeMachine()
			machine.done[kubeadmUnit] = kubeadmUnitDone
			machine.apiLate = time.Hour
			begin := time.Now()
			results, err := machine.setUp(t.Context())
			if !errors.Is(err, errNoAPIServer) || len(results) != 1 ||
				!strings.HasPrefix(err.Error(), "kubeadm: "+kubeadmUnit+": ") {
				t.Fatalf("setUp() = %v, %v", results, err)
			}
			if waited := time.Since(begin); waited != unitAPIServerTimeout {
				t.Errorf("waited %s, want %s", waited, unitAPIServerTimeout)
			}
			if want := []string{addressesUnit, kubeadmUnit}; !reflect.DeepEqual(machine.started, want) {
				t.Errorf("started %q, want %q", machine.started, want)
			}
			if slices.Contains(machine.ran, kubeadmUnit) {
				t.Errorf("ran %q", machine.ran)
			}
		})
	})
}

func TestSetUpEndsWithItsContextWhileItWaits(t *testing.T) {
	t.Parallel()

	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
		defer cancel()
		machine := newFakeMachine()
		machine.silent = 1000
		if _, err := machine.setUp(ctx); !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("setUp() = %v, want context.DeadlineExceeded", err)
		}
		if len(machine.started) != 0 {
			t.Errorf("started %q", machine.started)
		}
	})
}

func TestSetUpGivesTheUnitsTheirEnvironment(t *testing.T) {
	t.Parallel()

	machine := newFakeMachine()
	for range 2 {
		results, err := machine.setUp(t.Context())
		checkSetUp(t, machine, results, err)
		if want := []string{
			"CLUSTER_NODE_ADDRESS=fd18:4f1c:14d::1",
			"CLUSTER_POD_RANGE=fd18:4f1c:14d:100::/56",
			"CLUSTER_SERVICE_RANGE=fd18:4f1c:14d:200::/112",
			"CLUSTER_TRUST_DOMAIN=" + testName,
		}; !reflect.DeepEqual(machine.environment, want) {
			t.Errorf("environment = %q, want %q", machine.environment, want)
		}
		machine.boot()
	}
}

// The unit refuses other addresses than the cluster has, in the same boot and
// after the next one. drydock returns its error and starts nothing else.
func TestSetUpDoesNotChangeTheAddressesOfACluster(t *testing.T) {
	t.Parallel()

	for name, between := range map[string]func(*fakeMachine){
		"same boot": func(*fakeMachine) {},
		"next boot": (*fakeMachine).boot,
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			machine := newFakeMachine()
			if _, err := machine.setUp(t.Context()); err != nil {
				t.Fatal(err)
			}
			cluster := machine.cluster
			between(machine)
			machine.started = nil
			results, err := machine.setUpWith(t.Context(), "fd00:1:2::/48")
			if !errors.Is(err, errAddresses) || results != nil ||
				!strings.HasPrefix(err.Error(), "addresses: "+addressesUnit+": ") ||
				!strings.Contains(err.Error(), "journal of ") {
				t.Fatalf("setUp() = %v, %v", results, err)
			}
			if want := []string{addressesUnit}; !reflect.DeepEqual(machine.started, want) {
				t.Errorf("started %q, want %q", machine.started, want)
			}
			if !reflect.DeepEqual(machine.cluster, cluster) {
				t.Errorf("the cluster changed from %q to %q", cluster, machine.cluster)
			}

			results, err = machine.setUp(t.Context())
			checkSetUp(t, machine, results, err)
		})
	}
}
