// SPDX-License-Identifier: GPL-2.0-only
//
// Copyright (C) 2026 Sovereignite contributors

package drydock

import (
	"context"
	"errors"
	"net/netip"
	"sync"

	pb "github.com/sovereignite/signal/v1"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/types/known/emptypb"
	"google.golang.org/protobuf/types/known/timestamppb"
)

// Server exposes only the two operations on the committed Bootstrap service.
type Server struct {
	pb.UnimplementedBootstrapServer

	open func(ula netip.Prefix) (*Coordinator, error)

	mu          sync.Mutex
	ula         netip.Prefix
	coordinator *Coordinator
}

// NewServer returns a server that opens the coordinator for the ULA in the
// first StartBootstrap call.
func NewServer(open func(ula netip.Prefix) (*Coordinator, error)) (*Server, error) {
	if open == nil {
		return nil, errors.New("bootstrap coordinator is required")
	}
	return &Server{open: open}, nil
}

// GetStatus implements the committed Bootstrap.GetStatus domain operation.
func (s *Server) GetStatus(
	ctx context.Context,
	_ *emptypb.Empty,
) (*pb.BootstrapStatus, error) {
	if s == nil {
		return nil, errors.New("bootstrap server is not configured")
	}
	s.mu.Lock()
	coordinator := s.coordinator
	s.mu.Unlock()
	if coordinator == nil {
		return &pb.BootstrapStatus{
			State:   pb.BootstrapState_BOOTSTRAP_STATE_NOT_STARTED,
			Message: "bootstrap has not started",
		}, nil
	}
	current, err := coordinator.GetStatus(ctx)
	if err != nil {
		return nil, err
	}
	return &pb.BootstrapStatus{
		State:       domainStateToProto(current.State),
		CurrentStep: string(current.CurrentStep),
		Message:     current.Message,
		UpdatedAt:   timestamppb.New(current.UpdatedAt),
	}, nil
}

// StartBootstrap implements the committed Bootstrap.StartBootstrap domain
// operation and returns the result of each step.
func (s *Server) StartBootstrap(
	ctx context.Context,
	request *pb.StartBootstrapRequest,
) (*pb.StartBootstrapResponse, error) {
	if s == nil {
		return nil, errors.New("bootstrap server is not configured")
	}
	ula, err := netip.ParsePrefix(request.GetUla())
	if err != nil {
		return nil, status.Error(codes.InvalidArgument, err.Error())
	}
	coordinator, err := s.coordinatorFor(ula)
	if err != nil {
		return nil, err
	}
	if err := coordinator.StartBootstrap(ctx); err != nil {
		return nil, err
	}
	steps, err := coordinator.CompletedSteps()
	if err != nil {
		return nil, err
	}
	response := &pb.StartBootstrapResponse{}
	for _, step := range steps {
		response.Steps = append(response.Steps, &pb.BootstrapStep{
			Name:        string(step.Step),
			CompletedAt: timestamppb.New(step.CompletedAt),
		})
	}
	return response, nil
}

func (s *Server) coordinatorFor(ula netip.Prefix) (*Coordinator, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.coordinator == nil {
		coordinator, err := s.open(ula)
		if err != nil {
			return nil, status.Error(codes.FailedPrecondition, err.Error())
		}
		s.coordinator, s.ula = coordinator, ula
	}
	if s.ula != ula {
		return nil, status.Errorf(codes.FailedPrecondition, "the cluster is being set up with %s", s.ula)
	}
	return s.coordinator, nil
}

// RegisterGrpcServer registers the Bootstrap service on the supplied gRPC
// server.
func (s *Server) RegisterGrpcServer(grpcServer *grpc.Server) {
	pb.RegisterBootstrapServer(grpcServer, s)
}

func domainStateToProto(state StatusState) pb.BootstrapState {
	switch state {
	case StatusNotStarted:
		return pb.BootstrapState_BOOTSTRAP_STATE_NOT_STARTED
	case StatusInProgress:
		return pb.BootstrapState_BOOTSTRAP_STATE_IN_PROGRESS
	case StatusComplete:
		return pb.BootstrapState_BOOTSTRAP_STATE_COMPLETE
	case StatusFailed:
		return pb.BootstrapState_BOOTSTRAP_STATE_FAILED
	default:
		return pb.BootstrapState_BOOTSTRAP_STATE_UNSPECIFIED
	}
}
