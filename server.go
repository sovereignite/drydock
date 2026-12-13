// SPDX-License-Identifier: GPL-2.0-only
//
// Copyright (C) 2026 Sovereignite contributors

// Package drydock sets up the Kubernetes cluster in a systemd-nspawn machine and
// answers the sovereignite.v1.Bootstrap calls.
package drydock

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"sync"
	"time"

	pb "github.com/sovereignite/signal/v1"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/types/known/emptypb"
	"google.golang.org/protobuf/types/known/timestamppb"
)

// Server answers the calls of the Bootstrap service.
type Server struct {
	pb.UnimplementedBootstrapServer

	machine *Machine

	// setup lets one StartBootstrap call run at a time.
	setup sync.Mutex

	mu sync.Mutex
	// current is what GetStatus returns. It lives as long as the process.
	current *pb.BootstrapStatus
}

// NewServer returns a server that sets up the cluster in the given machine.
func NewServer(machine *Machine) *Server {
	return &Server{
		machine: machine,
		current: &pb.BootstrapStatus{
			State:   pb.BootstrapState_BOOTSTRAP_STATE_NOT_STARTED,
			Message: "bootstrap has not started",
		},
	}
}

// GetStatus returns where the last StartBootstrap call of this process is.
func (s *Server) GetStatus(context.Context, *emptypb.Empty) (*pb.BootstrapStatus, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.current, nil
}

// StartBootstrap sets up the cluster, or brings back the one that is there,
// and returns the result of each step. The error names the step that failed.
func (s *Server) StartBootstrap(
	ctx context.Context,
	request *pb.StartBootstrapRequest,
) (*pb.StartBootstrapResponse, error) {
	ula, err := parseULA(request.GetUla())
	if err != nil {
		return nil, status.Error(codes.InvalidArgument, err.Error())
	}
	s.setup.Lock()
	defer s.setup.Unlock()

	var current string
	results, err := setUpCluster(ctx, s.machine, ula, func(name string) {
		current = name
		s.setStatus(pb.BootstrapState_BOOTSTRAP_STATE_IN_PROGRESS, name, "the cluster is being set up")
	})
	if err != nil {
		s.setStatus(pb.BootstrapState_BOOTSTRAP_STATE_FAILED, current, err.Error())
		if errors.Is(err, errForeignAddresses) {
			return nil, status.Error(codes.FailedPrecondition, err.Error())
		}
		return nil, err
	}
	s.setStatus(pb.BootstrapState_BOOTSTRAP_STATE_COMPLETE, current, "the cluster is set up")

	response := &pb.StartBootstrapResponse{}
	for _, result := range results {
		response.Steps = append(response.Steps, &pb.BootstrapStep{
			Name:        result.name,
			CompletedAt: timestamppb.New(result.completedAt),
		})
	}
	return response, nil
}

// setStatus replaces the status; a returned one is never changed.
func (s *Server) setStatus(state pb.BootstrapState, step, message string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.current = &pb.BootstrapStatus{
		State:       state,
		CurrentStep: step,
		Message:     message,
		UpdatedAt:   timestamppb.New(time.Now()),
	}
}

// RegisterGrpcServer registers the Bootstrap service on the supplied gRPC
// server.
func (s *Server) RegisterGrpcServer(grpcServer *grpc.Server) {
	pb.RegisterBootstrapServer(grpcServer, s)
}

func parseULA(value string) (netip.Prefix, error) {
	ula, err := netip.ParsePrefix(value)
	if err != nil {
		return netip.Prefix{}, err
	}
	if !ula.Addr().Is6() || ula.Addr().As16()[0] != 0xfd || ula.Bits() != 48 || ula != ula.Masked() {
		return netip.Prefix{}, fmt.Errorf("%s is not a /48 in fd00::/8", value)
	}
	return ula, nil
}
