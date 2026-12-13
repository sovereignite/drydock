// SPDX-License-Identifier: GPL-2.0-only
//
// Copyright (C) 2026 Sovereignite contributors

package main

import (
	"errors"
	"net/netip"
	"strings"
	"testing"

	"github.com/sovereignite/drydock"
	"github.com/sovereignite/signal/socket"
	pb "github.com/sovereignite/signal/v1"
)

func TestRunNeedsItsSocket(t *testing.T) {
	if err := run(nil); !errors.Is(err, socket.ErrNotActivated) {
		t.Fatalf("run() = %v, want ErrNotActivated", err)
	}
}

func TestRunRejectsArguments(t *testing.T) {
	if err := run([]string{"status"}); err == nil || errors.Is(err, socket.ErrNotActivated) {
		t.Fatalf("run(status) = %v", err)
	}
}

func TestStartBootstrapNamesTheStepThatFailed(t *testing.T) {
	server, err := drydock.NewServer(newStubCoordinator)
	if err != nil {
		t.Fatal(err)
	}
	_, err = server.StartBootstrap(
		t.Context(),
		&pb.StartBootstrapRequest{Ula: netip.MustParsePrefix("fd18:4f1c:14d::/48").String()},
	)
	if err == nil ||
		!strings.Contains(err.Error(), string(drydock.StepTPMKeyManagerCASigning)) ||
		!strings.Contains(err.Error(), errStubDependencyUnavailable.Error()) {
		t.Fatalf("StartBootstrap() = %v", err)
	}
}
