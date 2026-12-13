// SPDX-License-Identifier: GPL-2.0-only
//
// Copyright (C) 2026 Sovereignite contributors

package drydock

import (
	"context"
	"errors"
	"net/netip"
	"path/filepath"
	"reflect"
	"testing"

	pb "github.com/sovereignite/signal/v1"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/types/known/emptypb"
)

func TestServerExposesCommittedBootstrapOperations(t *testing.T) {
	t.Parallel()

	serverType := reflect.TypeFor[*Server]()
	exportedMethods := make([]string, 0, serverType.NumMethod())
	for index := range serverType.NumMethod() {
		method := serverType.Method(index)
		exportedMethods = append(exportedMethods, method.Name)
	}
	want := []string{"GetStatus", "RegisterGrpcServer", "StartBootstrap"}
	if !reflect.DeepEqual(exportedMethods, want) {
		t.Fatalf("exported Server methods = %#v, want %#v", exportedMethods, want)
	}
}

func TestServerSetsUpTheClusterForTheULAInTheRequest(t *testing.T) {
	t.Parallel()

	config := validTestConfiguration()
	store, err := NewFileJournalStore(
		filepath.Join(secureTempDir(t), "journal.json"),
	)
	if err != nil {
		t.Fatal(err)
	}
	var opened []netip.Prefix
	server, err := NewServer(func(ula netip.Prefix) (*Coordinator, error) {
		opened = append(opened, ula)
		return newTestCoordinator(
			t,
			config,
			store,
			newFakeUpstreams(config),
			&fakePreparedPublisher{},
			coordinatorHooks{},
		), nil
	})
	if err != nil {
		t.Fatal(err)
	}
	current, err := server.GetStatus(context.Background(), &emptypb.Empty{})
	if err != nil {
		t.Fatal(err)
	}
	if current.State != pb.BootstrapState_BOOTSTRAP_STATE_NOT_STARTED {
		t.Fatalf("initial status = %#v", current)
	}
	request := &pb.StartBootstrapRequest{Ula: config.ULA.String()}
	for range 2 {
		response, err := server.StartBootstrap(context.Background(), request)
		if err != nil {
			t.Fatal(err)
		}
		if len(response.GetSteps()) != len(orderedSteps) {
			t.Fatalf("got %d step results, want %d", len(response.GetSteps()), len(orderedSteps))
		}
		for index, step := range response.GetSteps() {
			if step.GetName() != string(orderedSteps[index]) || step.GetCompletedAt().AsTime().IsZero() {
				t.Errorf("step %d = %v, want %q", index, step, orderedSteps[index])
			}
		}
	}
	if len(opened) != 1 || opened[0] != config.ULA {
		t.Fatalf("coordinator opened for %v", opened)
	}
	current, err = server.GetStatus(context.Background(), &emptypb.Empty{})
	if err != nil {
		t.Fatal(err)
	}
	if current.State != pb.BootstrapState_BOOTSTRAP_STATE_COMPLETE {
		t.Fatalf("final status = %#v", current)
	}
	if _, err := server.StartBootstrap(
		context.Background(),
		&pb.StartBootstrapRequest{Ula: "fd00:1:2::/48"},
	); status.Code(err) != codes.FailedPrecondition {
		t.Fatalf("second ULA = %v, want FailedPrecondition", err)
	}
}

func TestServerRejectsMissingInput(t *testing.T) {
	t.Parallel()

	if _, err := NewServer(nil); err == nil {
		t.Fatal("NewServer(nil) succeeded")
	}
	server, err := NewServer(func(netip.Prefix) (*Coordinator, error) {
		t.Error("the coordinator was opened without a ULA")
		return nil, errors.New("unexpected")
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := server.StartBootstrap(
		context.Background(),
		&pb.StartBootstrapRequest{},
	); status.Code(err) != codes.InvalidArgument {
		t.Fatalf("StartBootstrap() without a ULA = %v, want InvalidArgument", err)
	}
}
