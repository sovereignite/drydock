// SPDX-License-Identifier: GPL-2.0-only
//
// Copyright (C) 2026 Sovereignite contributors

// Command drydock answers the sovereignite.v1.Bootstrap calls on the socket
// systemd passes to it (sovereignite-drydock.socket). The user's application asks
// for the state of the setup on drydock's own network port.
//
// "drydock mesh-ca" is the part that runs in the Kubernetes machine and makes the
// key of the mesh's CA. drydock starts it there and answers its request.
package main

import (
	"context"
	"fmt"
	"log/slog"
	"os"
	"os/signal"
	"slices"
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
	if slices.Equal(arguments, []string{drydock.MeshCACommand}) {
		return drydock.MakeMeshCA(ctx, os.Stdout, os.Stdin)
	}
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
	server := drydock.NewServer(drydock.NewMachine(machineName), signMeshCA(trust))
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

// signMeshCA has admiralty sign the CA of the cluster's mesh.
func signMeshCA(trust pb.TrustClient) drydock.MeshCASigner {
	return func(ctx context.Context, request []byte) ([][]byte, error) {
		answer, err := trust.IssueMeshCA(ctx, &pb.IssueMeshCARequest{CertificateRequestDer: request})
		if err != nil {
			return nil, fmt.Errorf("admiralty: sign the mesh CA: %w", err)
		}
		return answer.GetCertificateChainDer(), nil
	}
}
