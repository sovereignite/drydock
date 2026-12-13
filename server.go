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
	"strings"
	"sync"
	"time"

	pb "github.com/sovereignite/signal/v1"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/emptypb"
	"google.golang.org/protobuf/types/known/timestamppb"
)

// Server answers the calls of the Bootstrap service.
type Server struct {
	pb.UnimplementedBootstrapServer

	machine  *Machine
	signMesh MeshCASigner

	// setup lets one StartBootstrap call run at a time.
	setup sync.Mutex

	mu sync.Mutex
	// current is what GetStatus returns. It lives as long as the process.
	current *pb.BootstrapStatus
}

// NewServer returns a server that sets up the cluster in the given machine and
// has the CA of its mesh signed by signMesh.
func NewServer(machine *Machine, signMesh MeshCASigner) *Server {
	current := &pb.BootstrapStatus{
		State:   pb.BootstrapState_BOOTSTRAP_STATE_NOT_STARTED,
		Message: "bootstrap has not started",
	}
	for _, step := range steps {
		current.Steps = append(current.Steps, notStarted(step.name))
	}
	return &Server{machine: machine, signMesh: signMesh, current: current}
}

// GetStatus returns where the last StartBootstrap call of this process is, with the
// state of each step and why it failed.
func (s *Server) GetStatus(context.Context, *emptypb.Empty) (*pb.BootstrapStatus, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.current, nil
}

// StartBootstrap sets up the cluster, finishes one whose setup was interrupted
// or brings back one that is complete, and returns the result of each step. The
// error names the step that failed.
//
// A cluster that is there needs no signature, so it comes back while the key
// hardware is locked. The call after the unlocking renews the CA of the mesh if
// that is due, and changes nothing else.
func (s *Server) StartBootstrap(
	ctx context.Context,
	request *pb.StartBootstrapRequest,
) (*pb.StartBootstrapResponse, error) {
	ula, err := parseULA(request.GetUla())
	if err != nil {
		return nil, status.Error(codes.InvalidArgument, err.Error())
	}
	trustDomain := request.GetIpnsName()
	if err := checkTrustDomain(trustDomain); err != nil {
		return nil, status.Error(codes.InvalidArgument, err.Error())
	}
	s.setup.Lock()
	defer s.setup.Unlock()

	cluster := &cluster{
		machine:     s.machine,
		addresses:   divideULA(ula),
		trustDomain: trustDomain,
		signMesh:    s.signMesh,
	}
	if err := cluster.setUp(ctx, s.report); err != nil {
		return nil, err
	}
	if cluster.notRenewed != "" {
		s.say("the cluster is set up; " + cluster.notRenewed)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return &pb.StartBootstrapResponse{Steps: s.current.GetSteps()}, nil
}

// report replaces the status with one that has the new state of a step; a returned
// status is never changed. A step that completed in an earlier call stays complete
// until it runs again, because what it set up is still there.
func (s *Server) report(reported *pb.BootstrapStep) {
	s.mu.Lock()
	defer s.mu.Unlock()
	current := &pb.BootstrapStatus{
		State:       pb.BootstrapState_BOOTSTRAP_STATE_COMPLETE,
		CurrentStep: reported.GetName(),
		Message:     "the cluster is set up",
		UpdatedAt:   timestamppb.New(time.Now()),
	}
	for _, step := range s.current.GetSteps() {
		switch {
		case step.GetName() == reported.GetName():
			step = reported
		case step.GetState() == pb.BootstrapState_BOOTSTRAP_STATE_FAILED:
			// In the call before this one.
			step = notStarted(step.GetName())
		}
		if step.GetState() != pb.BootstrapState_BOOTSTRAP_STATE_COMPLETE {
			current.State = pb.BootstrapState_BOOTSTRAP_STATE_IN_PROGRESS
			current.Message = "the cluster is being set up"
		}
		current.Steps = append(current.Steps, step)
	}
	if reported.GetState() == pb.BootstrapState_BOOTSTRAP_STATE_FAILED {
		current.State = reported.GetState()
		current.Message = reported.GetName() + ": " + reported.GetError()
	}
	s.current = current
}

// say replaces the message of the status.
func (s *Server) say(message string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	current := proto.CloneOf(s.current)
	current.Message = message
	s.current = current
}

func notStarted(name string) *pb.BootstrapStep {
	return &pb.BootstrapStep{Name: name, State: pb.BootstrapState_BOOTSTRAP_STATE_NOT_STARTED}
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

// checkTrustDomain checks that a name can be the trust domain of SPIFFE IDs
// (SPIFFE-ID, section 2.1).
func checkTrustDomain(name string) error {
	if name == "" {
		return errors.New("the machine's IPNS name is missing")
	}
	if len(name) > 255 || strings.Trim(name, "abcdefghijklmnopqrstuvwxyz0123456789.-_") != "" {
		return fmt.Errorf("%q cannot be the trust domain of the mesh", name)
	}
	return nil
}
