// SPDX-License-Identifier: GPL-2.0-only
//
// Copyright (C) 2026 Sovereignite contributors

package drydock

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"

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
	return &pb.StartBootstrapRequest{Ula: testULA}
}

func TestStartBootstrapReturnsEachStepOnEveryCall(t *testing.T) {
	t.Parallel()

	server := NewServer(newFakeMachine().machine())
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
		checkStatus(t, server, completeState, "istio", "is set up")
		checkSteps(t, server, slices.Repeat([]pb.BootstrapState{completeState}, len(steps))...)
	}
}

func TestGetStatusFollowsStartBootstrap(t *testing.T) {
	t.Parallel()

	fake := newFakeMachine()
	machine := fake.machine()
	server := NewServer(machine)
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
			completeState, completeState, inProgressState, notStartedState, notStartedState, notStartedState)
		return errors.New("no network")
	}
	_, err := server.StartBootstrap(t.Context(), testRequest())
	if err == nil || !strings.HasPrefix(err.Error(), "cni: ") || !strings.Contains(err.Error(), "no network") {
		t.Fatalf("StartBootstrap() = %v", err)
	}
	checkStatus(t, server, failedState, "cni", "no network")
	checkSteps(t, server, completeState, completeState, failedState, notStartedState, notStartedState, notStartedState)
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
				inProgressState, completeState, notStartedState, notStartedState, notStartedState, notStartedState)
		}
		return nil
	}
	if _, err := server.StartBootstrap(t.Context(), testRequest()); err != nil {
		t.Fatal(err)
	}
	checkStatus(t, server, completeState, "istio", "is set up")
	if failed.GetState() != failedState || failed.GetSteps()[2].GetState() != failedState {
		t.Errorf("a returned status changed: %v", failed)
	}
}

// The setup is complete only with its last step.
func TestGetStatusBetweenTwoSteps(t *testing.T) {
	t.Parallel()

	server := NewServer(newFakeMachine().machine())
	for index, step := range steps {
		server.report(&pb.BootstrapStep{Name: step.name, State: completeState, CompletedAt: timestamppb.Now()})
		if index < len(steps)-1 {
			checkStatus(t, server, inProgressState, step.name, "being set up")
		}
	}
	checkStatus(t, server, completeState, "istio", "is set up")
}

func TestStartBootstrapNeedsAULA(t *testing.T) {
	t.Parallel()

	machine := newFakeMachine()
	server := NewServer(machine.machine())
	for _, ula := range []string{"", "fd00::1", "fd00::/56", "fd00::1/48", "fc00::/48", "2001:db8::/48", "253.0.0.0/8"} {
		_, err := server.StartBootstrap(t.Context(), &pb.StartBootstrapRequest{Ula: ula})
		if status.Code(err) != codes.InvalidArgument {
			t.Errorf("StartBootstrap(%q) = %v, want InvalidArgument", ula, err)
		}
	}
	if len(machine.started) != 0 {
		t.Errorf("started %q without a ULA", machine.started)
	}
	checkStatus(t, server, notStartedState, "", "not started")
}
