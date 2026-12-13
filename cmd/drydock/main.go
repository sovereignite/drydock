// SPDX-License-Identifier: GPL-2.0-only
//
// Copyright (C) 2026 Sovereignite contributors

// Command drydock answers the sovereignite.v1.Bootstrap calls on the socket
// systemd passes to it (sovereignite-drydock.socket).
package main

import (
	"context"
	"fmt"
	"log/slog"
	"os"
	"os/signal"
	"syscall"

	"github.com/sovereignite/drydock"
	"github.com/sovereignite/signal/socket"
)

// machineName is the machinectl name of the machine the cluster runs in.
const machineName = "kubernetes"

func main() {
	if err := run(os.Args[1:]); err != nil {
		slog.Error("bootstrap service stopped", "error", err)
		os.Exit(1)
	}
}

func run(arguments []string) error {
	if len(arguments) != 0 {
		return fmt.Errorf("unexpected arguments: %v", arguments)
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	server := drydock.NewServer(drydock.NewMachine(machineName))
	return socket.Serve(ctx, server.RegisterGrpcServer)
}
