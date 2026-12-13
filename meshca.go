// SPDX-License-Identifier: GPL-2.0-only
//
// Copyright (C) 2026 Sovereignite contributors

package drydock

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"os/exec"
	"slices"
	"strings"
	"time"
)

// istiod reads its CA from this Secret, and again when the Secret changes
// (Istio 1.32.1, pilot/pkg/bootstrap/istio_ca.go).
const (
	meshCANamespace = "istio-system"
	meshCASecret    = "cacerts"

	meshCACertificate = "ca-cert.pem"
	meshCAKey         = "ca-key.pem"
	// meshCAChain is what every workload sends in front of the root CA.
	meshCAChain = "cert-chain.pem"
	meshCARoots = "root-cert.pem"
)

// meshCAKeySecret has the key of a new mesh CA, as meshCAKey, from before its
// certificate is asked for until the CA is in meshCASecret. admiralty returns the
// certificate that it has for a key, so a setup that failed in between needs no
// second signature.
const meshCAKeySecret = "mesh-ca-key"

const (
	certificateBlock        = "CERTIFICATE"
	certificateRequestBlock = "CERTIFICATE REQUEST"
	privateKeyBlock         = "PRIVATE KEY"
	// renewalHeader is in the request if the mesh already has a CA.
	renewalHeader = "Renewal"
)

// MeshCASigner has the CA of the cluster's mesh signed. It gets a PKCS #10
// request and returns the CA's certificate and every one above it, up to the
// root CA, in DER.
type MeshCASigner func(ctx context.Context, request []byte) ([][]byte, error)

// kubectl runs kubectl with the given standard input and returns its output.
type kubectl func(ctx context.Context, input []byte, arguments ...string) ([]byte, error)

// MakeMeshCA makes the CA of the cluster's mesh, and a new one when two thirds of
// its life have passed. It runs in the Kubernetes machine. There it makes the
// private key, and the key never leaves the cluster's Secrets.
//
// It writes the certificate request to requests, as one PEM block, and reads the
// certificates from answer until its end. If no new CA is due it writes nothing.
// Without an answer it keeps the key for the next run and changes nothing else.
func MakeMeshCA(ctx context.Context, requests io.Writer, answer io.Reader) error {
	return makeMeshCA(ctx, runKubectl, requests, answer)
}

func makeMeshCA(ctx context.Context, run kubectl, requests io.Writer, answer io.Reader) error {
	current, err := readSecret(ctx, run, meshCASecret)
	if err != nil {
		return err
	}
	request := &pem.Block{Type: certificateRequestBlock}
	if ca := currentMeshCA(current); ca != nil {
		if !renewalDue(ca, time.Now()) {
			return nil
		}
		request.Headers = map[string]string{renewalHeader: "yes"}
	}
	key, err := newMeshCAKey(ctx, run)
	if err != nil {
		return err
	}
	request.Bytes, err = x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{}, key)
	if err != nil {
		return err
	}
	if err := pem.Encode(requests, request); err != nil {
		return fmt.Errorf("send the certificate request: %w", err)
	}
	reply, err := io.ReadAll(answer)
	if err != nil {
		return fmt.Errorf("read the certificates of the mesh CA: %w", err)
	}
	secret, err := newMeshCA(key, reply, current[meshCARoots], time.Now())
	if err != nil {
		return err
	}
	if err := writeSecret(ctx, run, meshCASecret, secret); err != nil {
		return err
	}
	return deleteSecret(ctx, run, meshCAKeySecret)
}

// newMeshCAKey returns the key that an earlier run kept, or makes one and keeps it.
func newMeshCAKey(ctx context.Context, run kubectl) (*ecdsa.PrivateKey, error) {
	kept, err := readSecret(ctx, run, meshCAKeySecret)
	if err != nil {
		return nil, err
	}
	if block, _ := pem.Decode(kept[meshCAKey]); block != nil {
		parsed, _ := x509.ParsePKCS8PrivateKey(block.Bytes)
		if key, ok := parsed.(*ecdsa.PrivateKey); ok {
			return key, nil
		}
	}
	// P-384 is the strongest curve istiod can sign with.
	key, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		return nil, err
	}
	encoded, err := encodeKey(key)
	if err != nil {
		return nil, err
	}
	return key, writeSecret(ctx, run, meshCAKeySecret, map[string][]byte{meshCAKey: encoded})
}

// readSecret returns the content of a Secret, nothing if there is none.
func readSecret(ctx context.Context, run kubectl, name string) (map[string][]byte, error) {
	output, err := run(
		ctx, nil,
		"--namespace="+meshCANamespace, "get", "secret", name, "--ignore-not-found", "--output=json",
	)
	if err != nil {
		return nil, fmt.Errorf("read the Secret %s: %w", name, err)
	}
	if len(bytes.TrimSpace(output)) == 0 {
		return nil, nil
	}
	var secret struct {
		Data map[string][]byte `json:"data"`
	}
	if err := json.Unmarshal(output, &secret); err != nil {
		return nil, fmt.Errorf("read the Secret %s: %w", name, err)
	}
	return secret.Data, nil
}

// writeSecret creates or replaces a Secret, and creates its namespace. A
// server-side apply leaves no copy of the key in an annotation.
func writeSecret(ctx context.Context, run kubectl, name string, data map[string][]byte) error {
	type object = map[string]any
	manifest, err := json.Marshal(object{
		"apiVersion": "v1",
		"kind":       "List",
		"items": []object{
			{"apiVersion": "v1", "kind": "Namespace", "metadata": object{"name": meshCANamespace}},
			{
				"apiVersion": "v1",
				"kind":       "Secret",
				"metadata":   object{"name": name, "namespace": meshCANamespace},
				"data":       data,
			},
		},
	})
	if err != nil {
		return err
	}
	if _, err := run(
		ctx, manifest,
		"apply", "--server-side", "--force-conflicts", "--field-manager=sovereignite-drydock", "--filename=-",
	); err != nil {
		return fmt.Errorf("write the Secret %s: %w", name, err)
	}
	return nil
}

func deleteSecret(ctx context.Context, run kubectl, name string) error {
	if _, err := run(
		ctx, nil,
		"--namespace="+meshCANamespace, "delete", "secret", name, "--ignore-not-found",
	); err != nil {
		return fmt.Errorf("delete the Secret %s: %w", name, err)
	}
	return nil
}

// currentMeshCA returns the mesh CA that the cluster has, whatever its dates are,
// or nil if there is none that istiod can use.
func currentMeshCA(data map[string][]byte) *x509.Certificate {
	chain, err := parseCertificates(slices.Concat(data[meshCACertificate], data[meshCAChain]))
	if err != nil || len(chain) == 0 {
		return nil
	}
	roots, err := parseCertificates(data[meshCARoots])
	if err != nil || checkMeshCA(chain, roots, chain[0].NotAfter) != nil {
		return nil
	}
	if _, err := tls.X509KeyPair(data[meshCACertificate], data[meshCAKey]); err != nil {
		return nil
	}
	return chain[0]
}

// renewalDue reports whether two thirds of a CA's life have passed. The last third
// is far longer than the 24 hours of the workloads' certificates, so none of these
// has to end early.
func renewalDue(ca *x509.Certificate, now time.Time) bool {
	return ca.NotAfter.Sub(now) <= ca.NotAfter.Sub(ca.NotBefore)/3
}

// newMeshCA returns the content of the Secret for a key and the certificates
// that came for it: the CA's own first, the root CA last.
//
// istiod takes a changed list of root CAs only if the old list is part of the new
// one or the other way round, and a running workload needs the root CA of every
// other one. The old root CAs therefore stay in the list until they end.
func newMeshCA(key *ecdsa.PrivateKey, answer, oldRoots []byte, now time.Time) (map[string][]byte, error) {
	chain, err := parseCertificates(answer)
	if err != nil {
		return nil, fmt.Errorf("the certificates of the mesh CA: %w", err)
	}
	if len(chain) < 2 {
		return nil, fmt.Errorf("%d certificates came for the mesh CA, want its own and those above it", len(chain))
	}
	if !key.PublicKey.Equal(chain[0].PublicKey) {
		return nil, errors.New("the certificate of the mesh CA is for another key")
	}
	last := len(chain) - 1
	roots := chain[last:]
	if err := checkMeshCA(chain[:last], roots, now); err != nil {
		return nil, fmt.Errorf("the certificate of the mesh CA: %w", err)
	}
	old, err := parseCertificates(oldRoots)
	if err != nil {
		return nil, fmt.Errorf("the root CAs of the cluster: %w", err)
	}
	for _, root := range old {
		if now.Before(root.NotAfter) && !slices.ContainsFunc(roots, root.Equal) {
			roots = append(roots, root)
		}
	}
	encodedKey, err := encodeKey(key)
	if err != nil {
		return nil, err
	}
	return map[string][]byte{
		meshCACertificate: encodeCertificates(chain[:1]),
		meshCAKey:         encodedKey,
		meshCAChain:       encodeCertificates(chain[:last]),
		meshCARoots:       encodeCertificates(roots),
	}, nil
}

// checkMeshCA checks what istiod checks before it uses a CA: the first
// certificate is a CA and leads to one of the root CAs.
func checkMeshCA(chain, roots []*x509.Certificate, now time.Time) error {
	if !chain[0].IsCA {
		return errors.New("it is not for a CA")
	}
	options := x509.VerifyOptions{
		Roots:         x509.NewCertPool(),
		Intermediates: x509.NewCertPool(),
		CurrentTime:   now,
		KeyUsages:     []x509.ExtKeyUsage{x509.ExtKeyUsageAny},
	}
	for _, root := range roots {
		options.Roots.AddCert(root)
	}
	for _, certificate := range chain[1:] {
		options.Intermediates.AddCert(certificate)
	}
	_, err := chain[0].Verify(options)
	return err
}

func parseCertificates(encoded []byte) ([]*x509.Certificate, error) {
	var certificates []*x509.Certificate
	for {
		encoded = bytes.TrimSpace(encoded)
		if len(encoded) == 0 {
			return certificates, nil
		}
		block, rest := pem.Decode(encoded)
		if block == nil || block.Type != certificateBlock {
			return nil, errors.New("not only certificates in PEM")
		}
		certificate, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			return nil, err
		}
		certificates = append(certificates, certificate)
		encoded = rest
	}
}

func encodeCertificates(certificates []*x509.Certificate) []byte {
	var encoded []byte
	for _, certificate := range certificates {
		encoded = append(encoded, encodeCertificate(certificate.Raw)...)
	}
	return encoded
}

func encodeKey(key *ecdsa.PrivateKey) ([]byte, error) {
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return nil, err
	}
	return pem.EncodeToMemory(&pem.Block{Type: privateKeyBlock, Bytes: der}), nil
}

func encodeCertificate(der []byte) []byte {
	return pem.EncodeToMemory(&pem.Block{Type: certificateBlock, Bytes: der})
}

func runKubectl(ctx context.Context, input []byte, arguments ...string) ([]byte, error) {
	var stdout, stderr bytes.Buffer
	command := exec.CommandContext(ctx, "/usr/bin/kubectl", append([]string{
		"--kubeconfig=/etc/kubernetes/admin.conf", "--request-timeout=30s",
	}, arguments...)...)
	command.Stdin, command.Stdout, command.Stderr = bytes.NewReader(input), &stdout, &stderr
	if err := command.Run(); err != nil {
		return nil, fmt.Errorf("kubectl: %w: %s", err, strings.TrimSpace(stderr.String()))
	}
	return stdout.Bytes(), nil
}
