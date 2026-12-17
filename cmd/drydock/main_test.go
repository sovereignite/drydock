// SPDX-License-Identifier: GPL-2.0-only
//
// Copyright (C) 2026 Sovereignite contributors

package main

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"math/big"
	"net"
	"net/url"
	"reflect"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/sovereignite/drydock"
	"github.com/sovereignite/signal/network"
	"github.com/sovereignite/signal/network/networktest"
	"github.com/sovereignite/signal/socket"
	pb "github.com/sovereignite/signal/v1"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/types/known/emptypb"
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

// identity is a key with the certificate it signed itself.
type identity struct {
	name string
	key  *ecdsa.PrivateKey
	der  []byte
}

func newIdentity(t *testing.T) identity {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	name, err := network.SPIFFEID(&key.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	uri, err := url.Parse(name)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		NotBefore:             time.Now(),
		NotAfter:              time.Now().Add(time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth, x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		URIs:                  []*url.URL{uri},
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, key.Public(), key)
	if err != nil {
		t.Fatal(err)
	}
	return identity{name: name, key: key, der: der}
}

// machine is admiralty and armory of a machine with an owner.
type machine struct {
	pb.TrustClient
	pb.KeysClient

	// identity is the machine's identity key, port the key that armory has for the
	// port.
	identity identity
	port     identity
	owner    string

	request []byte
	err     error
}

func (m *machine) GetOwner(context.Context, *emptypb.Empty, ...grpc.CallOption) (*pb.GetOwnerResponse, error) {
	return &pb.GetOwnerResponse{OwnerSpiffeId: m.owner}, nil
}

func (m *machine) GetPortCertificate(
	context.Context, *emptypb.Empty, ...grpc.CallOption,
) (*pb.GetPortCertificateResponse, error) {
	return &pb.GetPortCertificateResponse{CertificateChainDer: [][]byte{m.port.der, m.identity.der}}, nil
}

func (m *machine) SignHandshake(
	_ context.Context, request *pb.SignHandshakeRequest, _ ...grpc.CallOption,
) (*pb.SignHandshakeResponse, error) {
	text := strings.Repeat(" ", 64) + "TLS 1.3, server CertificateVerify\x00"
	digest := sha256.Sum256(append([]byte(text), request.GetTranscriptHash()...))
	signature, err := m.port.key.Sign(rand.Reader, digest[:], crypto.SHA256)
	return &pb.SignHandshakeResponse{Signature: signature}, err
}

func (m *machine) IssueMeshCA(
	_ context.Context, request *pb.IssueMeshCARequest, _ ...grpc.CallOption,
) (*pb.IssueMeshCAResponse, error) {
	if m.err != nil {
		return nil, m.err
	}
	m.request = request.GetCertificateRequestDer()
	return &pb.IssueMeshCAResponse{CertificateChainDer: [][]byte{[]byte("CA"), []byte("root")}}, nil
}

// The owner's application asks for the state of the setup, and can do nothing else.
func TestTheApplicationMayOnlyAskForTheStatus(t *testing.T) {
	t.Parallel()

	application := newIdentity(t)
	m := &machine{identity: newIdentity(t), port: newIdentity(t), owner: application.name}
	config := portConfig(drydock.NewServer(drydock.NewMachine(machineName), signMeshCA(m)), m, m)
	networktest.OnLoopback(&config)
	port, err := network.NewPort(config)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(port.Close)
	opened, err := port.OpenPort(t.Context(), &emptypb.Empty{})
	if err != nil {
		t.Fatal(err)
	}
	if opened.GetService() != "drydock" {
		t.Errorf("service = %q", opened.GetService())
	}

	dial := func(caller identity) pb.BootstrapClient {
		connection, err := grpc.NewClient(
			"passthrough:///"+net.JoinHostPort("127.0.0.1", strconv.Itoa(int(opened.GetPort()))),
			grpc.WithTransportCredentials(credentials.NewTLS(&tls.Config{
				MinVersion:         tls.VersionTLS13,
				Certificates:       []tls.Certificate{{Certificate: [][]byte{caller.der}, PrivateKey: caller.key}},
				InsecureSkipVerify: true, //nolint:gosec // VerifyPeerCertificate compares it.
				VerifyPeerCertificate: func(certificates [][]byte, _ [][]*x509.Certificate) error {
					if !reflect.DeepEqual(certificates, [][]byte{m.port.der, m.identity.der}) {
						return errors.New("this is another machine")
					}
					return nil
				},
			})),
		)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = connection.Close() })
		return pb.NewBootstrapClient(connection)
	}

	owner := dial(application)
	answer, err := owner.GetStatus(t.Context(), &emptypb.Empty{})
	if err != nil {
		t.Fatal(err)
	}
	if len(answer.GetSteps()) == 0 || answer.GetSteps()[0].GetName() != "addresses" {
		t.Errorf("status = %v", answer)
	}
	_, err = owner.StartBootstrap(t.Context(), &pb.StartBootstrapRequest{Ula: "no", IpnsName: "name"})
	if status.Code(err) != codes.Unimplemented {
		t.Errorf("StartBootstrap() = %v, want Unimplemented", err)
	}
	_, err = dial(newIdentity(t)).GetStatus(t.Context(), &emptypb.Empty{})
	if status.Code(err) != codes.PermissionDenied {
		t.Errorf("GetStatus() of another application = %v, want PermissionDenied", err)
	}
}

func TestSignMeshCA(t *testing.T) {
	t.Parallel()

	m := &machine{}
	chain, err := signMeshCA(m)(t.Context(), []byte("request"))
	if err != nil {
		t.Fatal(err)
	}
	if string(m.request) != "request" || !reflect.DeepEqual(chain, [][]byte{[]byte("CA"), []byte("root")}) {
		t.Errorf("request = %q, chain = %q", m.request, chain)
	}

	m.err = status.Error(codes.FailedPrecondition, "the key hardware is locked")
	if _, err := signMeshCA(m)(t.Context(), nil); !errors.Is(err, m.err) {
		t.Errorf("signMeshCA() = %v, want %v", err, m.err)
	}
}
