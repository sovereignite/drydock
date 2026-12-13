// SPDX-License-Identifier: GPL-2.0-only
//
// Copyright (C) 2026 Sovereignite contributors

package drydock

import (
	"context"
	"errors"
	"strings"
	"testing"

	pb "github.com/sovereignite/signal/v1"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/types/known/emptypb"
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

func TestStartBootstrapReturnsEachStepOnEveryCall(t *testing.T) {
	t.Parallel()

	cluster := &fakeCluster{addresses: ownAddresses}
	server := NewServer(cluster.machine())
	checkStatus(t, server, pb.BootstrapState_BOOTSTRAP_STATE_NOT_STARTED, "", "not started")
	for range 2 {
		response, err := server.StartBootstrap(t.Context(), &pb.StartBootstrapRequest{Ula: testULA})
		if err != nil {
			t.Fatal(err)
		}
		if len(response.GetSteps()) != len(steps) {
			t.Fatalf("steps = %v", response.GetSteps())
		}
		for index, result := range response.GetSteps() {
			if result.GetName() != steps[index].name || result.GetCompletedAt().GetSeconds() < 1797000000 {
				t.Errorf("step %d = %v, want %q", index, result, steps[index].name)
			}
		}
		checkStatus(t, server, pb.BootstrapState_BOOTSTRAP_STATE_COMPLETE, addressCheck, "is set up")
		cluster.exists = true
	}
}

func TestGetStatusFollowsStartBootstrap(t *testing.T) {
	t.Parallel()

	cluster := &fakeCluster{addresses: ownAddresses}
	machine := cluster.machine()
	server := NewServer(machine)
	machine.run = func(ctx context.Context, program string, arguments ...string) (string, error) {
		if arguments[len(arguments)-1] == cniUnit && arguments[1] == "start" {
			checkStatus(t, server, pb.BootstrapState_BOOTSTRAP_STATE_IN_PROGRESS, "cni", "being set up")
			return "", errors.New("no network")
		}
		return cluster.run(ctx, program, arguments...)
	}
	_, err := server.StartBootstrap(t.Context(), &pb.StartBootstrapRequest{Ula: testULA})
	if err == nil || !strings.HasPrefix(err.Error(), "cni: ") || !strings.Contains(err.Error(), "no network") {
		t.Fatalf("StartBootstrap() = %v", err)
	}
	checkStatus(t, server, pb.BootstrapState_BOOTSTRAP_STATE_FAILED, "cni", "no network")
}

func TestStartBootstrapDoesNotReportAClusterWithForeignAddresses(t *testing.T) {
	t.Parallel()

	server := NewServer((&fakeCluster{addresses: fixedAddresses}).machine())
	response, err := server.StartBootstrap(t.Context(), &pb.StartBootstrapRequest{Ula: testULA})
	if status.Code(err) != codes.FailedPrecondition || response != nil {
		t.Fatalf("StartBootstrap() = %v, %v, want FailedPrecondition", response, err)
	}
	checkStatus(t, server, pb.BootstrapState_BOOTSTRAP_STATE_FAILED, addressCheck, "fdee:7e57::1")
}

func TestStartBootstrapNeedsAULA(t *testing.T) {
	t.Parallel()

	cluster := &fakeCluster{}
	server := NewServer(cluster.machine())
	for _, ula := range []string{"", "fd00::1", "fd00::/56", "fd00::1/48", "fc00::/48", "2001:db8::/48", "253.0.0.0/8"} {
		_, err := server.StartBootstrap(t.Context(), &pb.StartBootstrapRequest{Ula: ula})
		if status.Code(err) != codes.InvalidArgument {
			t.Errorf("StartBootstrap(%q) = %v, want InvalidArgument", ula, err)
		}
	}
	if len(cluster.started) != 0 {
		t.Errorf("started %q without a ULA", cluster.started)
	}
	checkStatus(t, server, pb.BootstrapState_BOOTSTRAP_STATE_NOT_STARTED, "", "not started")
}
