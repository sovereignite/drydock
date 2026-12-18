// SPDX-License-Identifier: GPL-2.0-only
//
// Copyright (C) 2026 Sovereignite contributors

package drydock

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"maps"
	"reflect"
	"slices"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	pb "github.com/sovereignite/signal/v1"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/types/known/emptypb"
	"google.golang.org/protobuf/types/known/timestamppb"
)

func checkStatus(t *testing.T, server *Server, state pb.BootstrapState, step, message string) {
	t.Helper()
	current, err := server.GetStatus(context.Background(), &emptypb.Empty{})
	if err != nil {
		t.Fatal(err)
	}
	if current.GetState() != state || current.GetCurrentStep() != step ||
		!strings.Contains(current.GetMessage(), message) {
		t.Fatalf("status = %v, want %s at %q with %q", current, state, step, message)
	}
	if hasTime := current.GetUpdatedAt() != nil; hasTime != (state != pb.BootstrapState_BOOTSTRAP_STATE_NOT_STARTED) {
		t.Fatalf("status = %v, updated_at is wrong", current)
	}
}

const (
	notStartedState = pb.BootstrapState_BOOTSTRAP_STATE_NOT_STARTED
	inProgressState = pb.BootstrapState_BOOTSTRAP_STATE_IN_PROGRESS
	completeState   = pb.BootstrapState_BOOTSTRAP_STATE_COMPLETE
	failedState     = pb.BootstrapState_BOOTSTRAP_STATE_FAILED
)

// checkSteps checks the states of all steps in GetStatus. Only a failed step has an
// error and only a complete one the time of it.
func checkSteps(t *testing.T, server *Server, want ...pb.BootstrapState) {
	t.Helper()
	current, err := server.GetStatus(context.Background(), &emptypb.Empty{})
	if err != nil {
		t.Fatal(err)
	}
	if len(current.GetSteps()) != len(steps) {
		t.Fatalf("steps = %v", current.GetSteps())
	}
	for index, step := range current.GetSteps() {
		if step.GetName() != steps[index].name || step.GetState() != want[index] {
			t.Errorf("step %d = %v, want %s %s", index, step, steps[index].name, want[index])
		}
		if hasError := step.GetError() != ""; hasError != (step.GetState() == failedState) {
			t.Errorf("step %d = %v, its error is wrong", index, step)
		}
		if hasTime := step.GetCompletedAt().AsTime().Unix() > 0; hasTime != (step.GetState() == completeState) {
			t.Errorf("step %d = %v, its time is wrong", index, step)
		}
	}
}

func testRequest() *pb.StartBootstrapRequest {
	return &pb.StartBootstrapRequest{Ula: testULA, IpnsName: testName}
}

func TestStartBootstrapReturnsEachStepOnEveryCall(t *testing.T) {
	t.Parallel()

	server := NewServer(newFakeMachine().machine(), signMesh)
	checkStatus(t, server, notStartedState, "", "not started")
	checkSteps(t, server, slices.Repeat([]pb.BootstrapState{notStartedState}, len(steps))...)
	for range 2 {
		response, err := server.StartBootstrap(t.Context(), testRequest())
		if err != nil {
			t.Fatal(err)
		}
		if len(response.GetSteps()) != len(steps) {
			t.Fatalf("steps = %v", response.GetSteps())
		}
		for index, result := range response.GetSteps() {
			if result.GetName() != steps[index].name || result.GetState() != completeState ||
				result.GetCompletedAt().AsTime().Unix() <= 0 {
				t.Errorf("step %d = %v, want %q", index, result, steps[index].name)
			}
		}
		checkStatus(t, server, completeState, "wireguard", "is set up")
		checkSteps(t, server, slices.Repeat([]pb.BootstrapState{completeState}, len(steps))...)
	}
}

func TestGetStatusFollowsStartBootstrap(t *testing.T) {
	t.Parallel()

	fake := newFakeMachine()
	machine := fake.machine()
	server := NewServer(machine, signMesh)
	// onStart is called when a unit starts.
	var onStart func(unit string) error
	machine.run = func(ctx context.Context, program string, arguments ...string) (string, error) {
		if last := arguments[len(arguments)-1]; strings.HasSuffix(last, ".service") && strings.HasSuffix(arguments[1], "start") {
			if err := onStart(last); err != nil {
				return "", err
			}
		}
		return fake.run(ctx, program, arguments...)
	}

	onStart = func(unit string) error {
		if unit != cniUnit {
			return nil
		}
		checkStatus(t, server, inProgressState, "cni", "being set up")
		checkSteps(t, server,
			completeState, completeState, inProgressState, notStartedState, notStartedState, notStartedState, notStartedState,
			notStartedState, notStartedState)
		return errors.New("no network")
	}
	_, err := server.StartBootstrap(t.Context(), testRequest())
	if err == nil || !strings.HasPrefix(err.Error(), "cni: ") || !strings.Contains(err.Error(), "no network") {
		t.Fatalf("StartBootstrap() = %v", err)
	}
	checkStatus(t, server, failedState, "cni", "no network")
	checkSteps(t, server, completeState, completeState, failedState,
		notStartedState, notStartedState, notStartedState, notStartedState, notStartedState, notStartedState)
	failed, err := server.GetStatus(t.Context(), &emptypb.Empty{})
	if err != nil {
		t.Fatal(err)
	}
	if got := failed.GetSteps()[2].GetError(); !strings.Contains(got, "no network") ||
		!strings.Contains(got, "journal of ") {
		t.Errorf("error of cni = %q", got)
	}

	// The next call starts with the first step; the error is one of the last call.
	onStart = func(unit string) error {
		if unit == addressesUnit {
			checkStatus(t, server, inProgressState, "addresses", "being set up")
			checkSteps(t, server,
				inProgressState, completeState, notStartedState, notStartedState, notStartedState, notStartedState, notStartedState,
				notStartedState, notStartedState)
		}
		return nil
	}
	if _, err := server.StartBootstrap(t.Context(), testRequest()); err != nil {
		t.Fatal(err)
	}
	checkStatus(t, server, completeState, "wireguard", "is set up")
	if failed.GetState() != failedState || failed.GetSteps()[2].GetState() != failedState {
		t.Errorf("a returned status changed: %v", failed)
	}
}

// The setup is complete only with its last step.
func TestGetStatusBetweenTwoSteps(t *testing.T) {
	t.Parallel()

	server := NewServer(newFakeMachine().machine(), signMesh)
	for index, step := range steps {
		server.report(&pb.BootstrapStep{Name: step.name, State: completeState, CompletedAt: timestamppb.Now()})
		if index < len(steps)-1 {
			checkStatus(t, server, inProgressState, step.name, "being set up")
		}
	}
	checkStatus(t, server, completeState, "wireguard", "is set up")
}

// lockedMachine is a machine whose user has to enter the PIN after every restart.
type lockedMachine struct {
	*fakeMachine
	*meshCluster

	ca *testCA
	// signError is admiralty's answer.
	signError error
	asked     int
}

var errLocked = pb.NewError(codes.FailedPrecondition, "the key hardware is locked", &pb.ErrorDetail{
	Reason: pb.ErrorReason_ERROR_REASON_KEY_HARDWARE_LOCKED,
})

func newLockedMachine(t *testing.T) *lockedMachine {
	t.Helper()
	return &lockedMachine{fakeMachine: newFakeMachine(), meshCluster: &meshCluster{}, ca: newDeviceCA(t)}
}

// newServer starts drydock.
func (m *lockedMachine) newServer(t *testing.T) *Server {
	machine := m.machine()
	machine.ask = func(ctx context.Context, answer answerFunc, program string, arguments ...string) error {
		err := m.meshCluster.ask(ctx, answer, program, arguments...)
		if err == nil {
			m.done[meshCAProgram] = stages[meshCAProgram]
		}
		return err
	}
	return NewServer(machine, func(_ context.Context, request []byte) ([][]byte, error) {
		m.asked++
		if m.signError != nil {
			return nil, fmt.Errorf("admiralty: %w", m.signError)
		}
		return m.ca.sign(t, request), nil
	})
}

func start(t *testing.T, server *Server) {
	t.Helper()
	if _, err := server.StartBootstrap(t.Context(), testRequest()); err != nil {
		t.Fatal(err)
	}
}

func checkMessage(t *testing.T, server *Server, want string) {
	t.Helper()
	current, err := server.GetStatus(context.Background(), &emptypb.Empty{})
	if err != nil {
		t.Fatal(err)
	}
	if current.GetMessage() != want {
		t.Errorf("message = %q, want %q", current.GetMessage(), want)
	}
}

// The host restarts, and the cluster is up before the user has entered the PIN. The
// call after that changes only the mesh CA, and only if its renewal is due.
func TestTheClusterComesBackWhileTheKeyHardwareIsLocked(t *testing.T) {
	t.Parallel()

	const setUp = "the cluster is set up"
	for name, test := range map[string]struct {
		off       time.Duration
		signError error
		message   string
	}{
		"no renewal is due":     {59 * day, errLocked, setUp},
		"a renewal is due":      {61 * day, errLocked, setUp + "; the renewal of the mesh's CA waits for the PIN"},
		"the mesh CA has ended": {91 * day, errLocked, setUp + "; the renewal of the mesh's CA waits for the PIN"},
		"admiralty has another error": {
			61 * day, errors.New("no device root CA"),
			setUp + "; the CA of the mesh was not renewed: admiralty: no device root CA",
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				due := test.message != setUp
				m := newLockedMachine(t)
				start(t, m.newServer(t))
				environment, secret := m.cluster, maps.Clone(m.secret)

				time.Sleep(test.off)
				m.boot()
				m.signError, m.asked = test.signError, 0
				server := m.newServer(t)
				start(t, server)
				checkStatus(t, server, completeState, "wireguard", setUp)
				checkSteps(t, server, slices.Repeat([]pb.BootstrapState{completeState}, len(steps))...)
				checkMessage(t, server, test.message)
				if m.asked != 0 && !due {
					t.Error("admiralty was asked for a signature")
				}
				// kubeadm made the cluster's other CAs in its one run.
				if want := []string{
					addressesUnit, cniUnit, gatewayUnit, istioUnit, networkDNSUnit, ipfsUnit, wireguardUnit,
				}; !reflect.DeepEqual(m.ran, want) {
					t.Errorf("ran %q, want %q", m.ran, want)
				}
				if !reflect.DeepEqual(m.cluster, environment) {
					t.Errorf("the cluster has %q, want %q", m.cluster, environment)
				}
				if !reflect.DeepEqual(m.secret, secret) {
					t.Error("the mesh has another CA")
				}

				m.signError, m.ran = nil, nil
				active := maps.Clone(m.active)
				time.Sleep(time.Hour)
				start(t, server)
				checkMessage(t, server, setUp)
				// This unit only compares the addresses.
				if want := []string{addressesUnit}; !reflect.DeepEqual(m.ran, want) {
					t.Errorf("after the unlocking ran %q, want %q", m.ran, want)
				}
				delete(active, addressesUnit)
				delete(m.active, addressesUnit)
				if !reflect.DeepEqual(m.active, active) || !reflect.DeepEqual(m.cluster, environment) {
					t.Error("the cluster changed after the unlocking")
				}
				if renewed := !bytes.Equal(m.secret["ca-cert.pem"], secret["ca-cert.pem"]); renewed != due {
					t.Errorf("the mesh CA was renewed: %t, want %t", renewed, due)
				}
				checkIstiodTakes(t, m.secret)
			})
		})
	}
}

// Without a CA for its mesh the setup cannot go on. The caller gets armory's reason,
// and the call after the unlocking finishes the setup.
func TestAClusterWithoutAMeshCANeedsThePIN(t *testing.T) {
	t.Parallel()

	synctest.Test(t, func(t *testing.T) {
		m := newLockedMachine(t)
		m.signError = errLocked
		server := m.newServer(t)
		_, err := server.StartBootstrap(t.Context(), testRequest())
		if status.Code(err) != codes.FailedPrecondition ||
			pb.ErrorDetailOf(err).GetReason() != pb.ErrorReason_ERROR_REASON_KEY_HARDWARE_LOCKED ||
			status.Convert(err).Message() != "mesh-ca: "+fmt.Errorf("admiralty: %w", errLocked).Error() {
			t.Fatalf("StartBootstrap() = %v", err)
		}
		checkStatus(t, server, failedState, "mesh-ca", "the key hardware is locked")
		checkSteps(t, server, completeState, completeState, completeState, completeState, failedState,
			notStartedState, notStartedState, notStartedState, notStartedState)

		m.signError, m.ran = nil, nil
		start(t, server)
		checkMessage(t, server, "the cluster is set up")
		if want := []string{addressesUnit, istioUnit, networkDNSUnit, ipfsUnit, wireguardUnit}; !reflect.DeepEqual(m.ran, want) {
			t.Errorf("after the unlocking ran %q, want %q", m.ran, want)
		}
		checkIstiodTakes(t, m.secret)
	})
}

// An error of the cluster itself ends the setup, also when a renewal is due.
func TestARenewalReturnsTheErrorOfTheCluster(t *testing.T) {
	t.Parallel()

	synctest.Test(t, func(t *testing.T) {
		m := newLockedMachine(t)
		server := m.newServer(t)
		start(t, server)
		time.Sleep(61 * day)
		m.meshCluster.writeError = errors.New("connection refused")
		_, err := server.StartBootstrap(t.Context(), testRequest())
		if !errors.Is(err, m.writeError) {
			t.Fatalf("StartBootstrap() = %v, want %v", err, m.writeError)
		}
		checkStatus(t, server, failedState, "mesh-ca", "connection refused")
	})
}

func TestStartBootstrapNeedsAULAAndAName(t *testing.T) {
	t.Parallel()

	machine := newFakeMachine()
	server := NewServer(machine.machine(), signMesh)
	check := func(ula, name string) {
		t.Helper()
		_, err := server.StartBootstrap(t.Context(), &pb.StartBootstrapRequest{Ula: ula, IpnsName: name})
		if status.Code(err) != codes.InvalidArgument {
			t.Errorf("StartBootstrap(%q, %q) = %v, want InvalidArgument", ula, name, err)
		}
	}
	for _, ula := range []string{"", "fd00::1", "fd00::/56", "fd00::1/48", "fc00::/48", "2001:db8::/48", "253.0.0.0/8"} {
		check(ula, testName)
	}
	for _, name := range []string{"", "a/b", "K51", "a b", "a\nb", strings.Repeat("a", 256)} {
		check(testULA, name)
	}
	if len(machine.started) != 0 {
		t.Errorf("started %q without a ULA and a name", machine.started)
	}
	checkStatus(t, server, notStartedState, "", "not started")
}
