// SPDX-License-Identifier: GPL-2.0-only
//
// Copyright (C) 2026 Sovereignite contributors

// Command drydock answers the sovereignite.v1.Bootstrap calls on the socket
// systemd passes to it (sovereignite-drydock.socket). The user's application asks
// for the state of the setup on drydock's own network port.
package main

import (
	"context"
	"fmt"
	"log/slog"
	"os"
	"os/signal"
	"syscall"

	"github.com/sovereignite/drydock"
	"github.com/sovereignite/signal/network"
	"github.com/sovereignite/signal/socket"
	pb "github.com/sovereignite/signal/v1"
	"google.golang.org/grpc"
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
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if len(arguments) != 0 {
		return fmt.Errorf("unexpected arguments: %v", arguments)
	}
	admiralty, err := socket.Dial("admiralty")
	if err != nil {
		return err
	}
	defer func() { _ = admiralty.Close() }()
	armory, err := socket.Dial("armory")
	if err != nil {
		return err
	}
	defer func() { _ = armory.Close() }()

	trust := pb.NewTrustClient(admiralty)
	server := drydock.NewServer(drydock.NewMachine(machineName))
	port, err := network.NewPort(portConfig(server, trust, pb.NewKeysClient(armory)))
	if err != nil {
		return err
	}
	defer port.Close()
	return socket.Serve(ctx, func(grpcServer *grpc.Server) {
		server.RegisterGrpcServer(grpcServer)
		pb.RegisterNetworkPortServer(grpcServer, port)
	})
}

// portConfig describes drydock's network port. The application may only ask for the
// state of the setup there.
func portConfig(server *drydock.Server, trust pb.TrustClient, keys pb.KeysClient) network.Config {
	return network.Config{
		Service:     "drydock",
		Register:    server.RegisterGrpcServer,
		Calls:       []string{pb.Bootstrap_GetStatus_FullMethodName},
		Certificate: network.MachineCertificate(network.Chain(trust), network.Sign(keys)),
		Owner:       network.Owner(trust),
	}
}
