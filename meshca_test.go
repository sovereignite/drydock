// SPDX-License-Identifier: GPL-2.0-only
//
// Copyright (C) 2026 Sovereignite contributors

package drydock

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"maps"
	"math/big"
	"reflect"
	"slices"
	"strings"
	"testing"
	"testing/synctest"
	"time"
)

const (
	day          = 24 * time.Hour
	meshCALife   = 90 * day
	deviceCALife = 365 * day
)

// testCA is a CA with its key.
type testCA struct {
	certificate *x509.Certificate
	key         *ecdsa.PrivateKey
}

// issue signs a certificate for a key with parent, or with the key itself.
func issue(t *testing.T, parent *testCA, key crypto.PublicKey, name string, life time.Duration, isCA bool) *x509.Certificate {
	t.Helper()
	template := &x509.Certificate{
		SerialNumber:          big.NewInt(time.Now().UnixNano()),
		Subject:               pkix.Name{CommonName: name},
		NotBefore:             time.Now(),
		NotAfter:              time.Now().Add(life),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		BasicConstraintsValid: true,
		IsCA:                  isCA,
	}
	if isCA {
		template.KeyUsage |= x509.KeyUsageCertSign
	}
	above := template
	if parent.certificate != nil {
		above = parent.certificate
	}
	der, err := x509.CreateCertificate(rand.Reader, template, above, key, parent.key)
	if err != nil {
		t.Fatal(err)
	}
	certificate, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return certificate
}

// newDeviceCA returns a root CA with a P-521 key, the strongest one armory uses.
func newDeviceCA(t *testing.T) *testCA {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P521(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	ca := &testCA{key: key}
	ca.renew(t)
	return ca
}

// renew replaces the certificate for the same key, as admiralty does.
func (ca *testCA) renew(t *testing.T) {
	t.Helper()
	ca.certificate = issue(t, &testCA{key: ca.key}, ca.key.Public(), "device root CA", deviceCALife, true)
}

// sign signs a mesh CA, as admiralty does.
func (ca *testCA) sign(t *testing.T, request []byte) [][]byte {
	t.Helper()
	parsed, err := x509.ParseCertificateRequest(request)
	if err != nil {
		t.Fatal(err)
	}
	if err := parsed.CheckSignature(); err != nil {
		t.Fatal(err)
	}
	mesh := issue(t, ca, parsed.PublicKey, "mesh CA", meshCALife, true)
	return [][]byte{mesh.Raw, ca.certificate.Raw}
}

// meshCluster is the kube-apiserver with the Secrets of the mesh CA, and the signer.
type meshCluster struct {
	// secret is cacerts, and key is mesh-ca-key.
	secret, key map[string][]byte
	err         error
	// writeError is the error when cacerts is written.
	writeError error

	arguments []string
	requests  [][]byte
}

func (c *meshCluster) kubectl(_ context.Context, input []byte, arguments ...string) ([]byte, error) {
	c.arguments = append(c.arguments, strings.Join(arguments, " "))
	if c.err != nil {
		return nil, c.err
	}
	secrets := map[string]*map[string][]byte{"cacerts": &c.secret, "mesh-ca-key": &c.key}
	if slices.Contains(arguments, "get") {
		secret := *secrets[arguments[3]]
		if secret == nil {
			return nil, nil
		}
		return json.Marshal(map[string]any{"data": secret})
	}
	if slices.Contains(arguments, "delete") {
		*secrets[arguments[3]] = nil
		return nil, nil
	}
	var list struct {
		Items []struct {
			Kind     string
			Metadata struct{ Name, Namespace string }
			Data     map[string][]byte
		}
	}
	if err := json.Unmarshal(input, &list); err != nil {
		return nil, err
	}
	if len(list.Items) != 2 || list.Items[0].Kind != "Namespace" || list.Items[0].Metadata.Name != "istio-system" ||
		list.Items[1].Kind != "Secret" || secrets[list.Items[1].Metadata.Name] == nil ||
		list.Items[1].Metadata.Namespace != "istio-system" {
		return nil, errors.New("unexpected manifest")
	}
	if list.Items[1].Metadata.Name == "cacerts" && c.writeError != nil {
		return nil, c.writeError
	}
	*secrets[list.Items[1].Metadata.Name] = list.Items[1].Data
	return nil, nil
}

// ask runs the program, as Machine.ask does in the machine.
func (c *meshCluster) ask(ctx context.Context, answer answerFunc, _ string, _ ...string) error {
	stdout, program := io.Pipe()
	answers, stdin := io.Pipe()
	ended := make(chan error, 1)
	go func() {
		err := makeMeshCA(ctx, c.kubectl, program, answers)
		_ = answers.Close()
		_ = program.Close()
		ended <- err
	}()
	answerErr := answerProgram(ctx, stdout, stdin, func(ctx context.Context, request *pem.Block) ([]byte, error) {
		c.requests = append(c.requests, request.Bytes)
		return answer(ctx, request)
	})
	_, _ = io.Copy(io.Discard, stdout)
	err := <-ended
	if answerErr != nil {
		return answerErr
	}
	return err
}

func (c *meshCluster) makeMeshCA(t *testing.T, sign func(request []byte) ([]byte, error)) error {
	t.Helper()
	return c.ask(t.Context(), func(_ context.Context, request *pem.Block) ([]byte, error) {
		return sign(request.Bytes)
	}, "")
}

func (c *meshCluster) signedBy(t *testing.T, ca *testCA) {
	t.Helper()
	if err := c.makeMeshCA(t, func(request []byte) ([]byte, error) {
		var answer []byte
		for _, certificate := range ca.sign(t, request) {
			answer = append(answer, encodeCertificate(certificate)...)
		}
		return answer, nil
	}); err != nil {
		t.Fatal(err)
	}
	checkIstiodTakes(t, c.secret)
}

// checkIstiodTakes checks the Secret as istiod 1.32.1 does when it starts
// (security/pkg/pki/util/keycertbundle.go, Verify, and
// security/pkg/pki/ca/ca.go, NewPluggedCertIstioCAOptions).
func checkIstiodTakes(t *testing.T, secret map[string][]byte) {
	t.Helper()
	roots, chain := x509.NewCertPool(), x509.NewCertPool()
	roots.AppendCertsFromPEM(secret["root-cert.pem"])
	chain.AppendCertsFromPEM(secret["cert-chain.pem"])
	pair, err := tls.X509KeyPair(secret["ca-cert.pem"], secret["ca-key.pem"])
	if err != nil {
		t.Fatal(err)
	}
	if _, err := pair.Leaf.Verify(x509.VerifyOptions{Roots: roots, Intermediates: chain}); err != nil {
		t.Fatal(err)
	}
	if key, ok := pair.PrivateKey.(*ecdsa.PrivateKey); !ok || key.Curve != elliptic.P384() || !pair.Leaf.IsCA {
		t.Fatalf("the mesh CA has a %T key, CA: %t", pair.PrivateKey, pair.Leaf.IsCA)
	}
	if len(secret) != 4 {
		t.Fatalf("the Secret has %q", slices.Collect(maps.Keys(secret)))
	}
}

// workload is a running pod: its certificate, what it sends with it, and the root
// CAs it checks others with. It keeps them until it asks istiod again.
type workload struct {
	certificate  *x509.Certificate
	chain, roots *x509.CertPool
}

func (c *meshCluster) newWorkload(t *testing.T) workload {
	t.Helper()
	pair, err := tls.X509KeyPair(c.secret["ca-cert.pem"], c.secret["ca-key.pem"])
	if err != nil {
		t.Fatal(err)
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	ca := &testCA{certificate: pair.Leaf, key: pair.PrivateKey.(*ecdsa.PrivateKey)}
	w := workload{
		certificate: issue(t, ca, key.Public(), "workload", day, false),
		chain:       x509.NewCertPool(),
		roots:       x509.NewCertPool(),
	}
	w.chain.AppendCertsFromPEM(c.secret["cert-chain.pem"])
	w.roots.AppendCertsFromPEM(c.secret["root-cert.pem"])
	return w
}

// checkTrust checks that two workloads accept each other's certificates.
func checkTrust(t *testing.T, a, b workload) {
	t.Helper()
	for _, pair := range [][2]workload{{a, b}, {b, a}} {
		if _, err := pair[0].certificate.Verify(x509.VerifyOptions{
			Roots:         pair[1].roots,
			Intermediates: pair[0].chain,
			KeyUsages:     []x509.ExtKeyUsage{x509.ExtKeyUsageAny},
		}); err != nil {
			t.Error(err)
		}
	}
}

func TestMakeMeshCA(t *testing.T) {
	t.Parallel()

	ca := newDeviceCA(t)
	cluster := &meshCluster{}
	cluster.signedBy(t, ca)

	want := []string{
		"--namespace=istio-system get secret cacerts --ignore-not-found --output=json",
		"--namespace=istio-system get secret mesh-ca-key --ignore-not-found --output=json",
		"apply --server-side --force-conflicts --field-manager=sovereignite-drydock --filename=-",
		"apply --server-side --force-conflicts --field-manager=sovereignite-drydock --filename=-",
		"--namespace=istio-system delete secret mesh-ca-key --ignore-not-found",
	}
	if !reflect.DeepEqual(cluster.arguments, want) {
		t.Errorf("kubectl was called with %q, want %q", cluster.arguments, want)
	}
	if !bytes.Equal(cluster.secret["cert-chain.pem"], cluster.secret["ca-cert.pem"]) {
		t.Errorf("cert-chain.pem = %s", cluster.secret["cert-chain.pem"])
	}
	if !bytes.Equal(cluster.secret["root-cert.pem"], encodeCertificate(ca.certificate.Raw)) {
		t.Errorf("root-cert.pem = %s", cluster.secret["root-cert.pem"])
	}
}

// admiralty signs a key only once, so the run after a failed one asks for the same key.
func TestMakeMeshCAAsksAgainWithTheSameKey(t *testing.T) {
	t.Parallel()

	ca := newDeviceCA(t)
	cluster := &meshCluster{writeError: errors.New("connection refused")}
	err := cluster.makeMeshCA(t, func(request []byte) ([]byte, error) {
		return slices.Concat(encodeCertificate(ca.sign(t, request)[0]), encodeCertificate(ca.certificate.Raw)), nil
	})
	if !errors.Is(err, cluster.writeError) {
		t.Fatalf("makeMeshCA() = %v, want %v", err, cluster.writeError)
	}
	cluster.writeError = nil
	cluster.signedBy(t, ca)

	var keys [][]byte
	for _, request := range cluster.requests {
		parsed, err := x509.ParseCertificateRequest(request)
		if err != nil {
			t.Fatal(err)
		}
		keys = append(keys, parsed.RawSubjectPublicKeyInfo)
	}
	if len(keys) != 2 || !bytes.Equal(keys[0], keys[1]) {
		t.Errorf("the requests are for the keys %x, want the same one twice", keys)
	}
	if cluster.key != nil {
		t.Error("the Secret mesh-ca-key is still there")
	}
}

// With a CA between the root CA and the mesh CA, workloads send both.
func TestMakeMeshCABelowAnotherCA(t *testing.T) {
	t.Parallel()

	root := newDeviceCA(t)
	key, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	between := &testCA{key: key, certificate: issue(t, root, key.Public(), "issuing CA", deviceCALife, true)}
	cluster := &meshCluster{}
	if err := cluster.makeMeshCA(t, func(request []byte) ([]byte, error) {
		return slices.Concat(
			encodeCertificate(between.sign(t, request)[0]),
			encodeCertificate(between.certificate.Raw),
			encodeCertificate(root.certificate.Raw),
		), nil
	}); err != nil {
		t.Fatal(err)
	}
	checkIstiodTakes(t, cluster.secret)
	want := append(slices.Clone(cluster.secret["ca-cert.pem"]), encodeCertificate(between.certificate.Raw)...)
	if !bytes.Equal(cluster.secret["cert-chain.pem"], want) {
		t.Errorf("cert-chain.pem = %s", cluster.secret["cert-chain.pem"])
	}
	checkTrust(t, cluster.newWorkload(t), cluster.newWorkload(t))
}

// istiod takes a new mesh CA without a restart if root-cert.pem stays the same, and
// running workloads accept those with a certificate from the new one.
func TestMakeMeshCARenewsItAfterTwoThirdsOfItsLife(t *testing.T) {
	t.Parallel()

	synctest.Test(t, func(t *testing.T) {
		ca := newDeviceCA(t)
		cluster := &meshCluster{}
		cluster.signedBy(t, ca)
		first := maps.Clone(cluster.secret)

		time.Sleep(60*day - time.Second)
		cluster.signedBy(t, ca)
		if !reflect.DeepEqual(cluster.secret, first) || len(cluster.requests) != 1 {
			t.Fatal("the mesh CA was replaced before two thirds of its life")
		}
		running := cluster.newWorkload(t)

		time.Sleep(time.Second)
		cluster.signedBy(t, ca)
		if bytes.Equal(cluster.secret["ca-cert.pem"], first["ca-cert.pem"]) ||
			bytes.Equal(cluster.secret["ca-key.pem"], first["ca-key.pem"]) {
			t.Fatal("the mesh CA was not replaced after two thirds of its life")
		}
		if !bytes.Equal(cluster.secret["root-cert.pem"], first["root-cert.pem"]) {
			t.Errorf("root-cert.pem changed")
		}
		checkTrust(t, running, cluster.newWorkload(t))
	})
}

// istiod takes another list of root CAs only if one list is part of the other
// (pilot/pkg/bootstrap/istio_ca.go, pemBundleHasSubsetRelation).
func TestMakeMeshCAKeepsTheOldRootCAUntilItEnds(t *testing.T) {
	t.Parallel()

	synctest.Test(t, func(t *testing.T) {
		ca := newDeviceCA(t)
		oldRoot := ca.certificate
		cluster := &meshCluster{}
		cluster.signedBy(t, ca)
		var sizes []int
		// admiralty renews the root CA after two thirds of its life, on day 244.
		// The old one ends on day 365, between the last two renewals.
		for at := 60; at <= 420; at += 60 {
			running := cluster.newWorkload(t)
			time.Sleep(12 * time.Hour)
			checkTrust(t, running, cluster.newWorkload(t))
			time.Sleep(59*day + 11*time.Hour)
			if at == 240 {
				time.Sleep(4 * day)
				ca.renew(t)
			}
			running = cluster.newWorkload(t)
			before := cluster.secret["root-cert.pem"]
			time.Sleep(time.Hour)
			cluster.signedBy(t, ca)
			checkTrust(t, running, cluster.newWorkload(t))

			roots, err := parseCertificates(cluster.secret["root-cert.pem"])
			if err != nil {
				t.Fatal(err)
			}
			old, err := parseCertificates(before)
			if err != nil {
				t.Fatal(err)
			}
			if !containsAll(roots, old) && !containsAll(old, roots) {
				t.Errorf("day %d: istiod would not take the new root CAs", at)
			}
			if !roots[0].Equal(ca.certificate) {
				t.Errorf("day %d: the newest root CA is not the first", at)
			}
			if hasOld := containsAll(roots, []*x509.Certificate{oldRoot}); hasOld != time.Now().Before(oldRoot.NotAfter) {
				t.Errorf("day %d: the old root CA is in the list: %t", at, hasOld)
			}
			sizes = append(sizes, len(roots))
		}
		if want := []int{1, 1, 1, 2, 2, 2, 1}; !reflect.DeepEqual(sizes, want) {
			t.Errorf("root CAs after each renewal: %v, want %v", sizes, want)
		}
	})
}

func containsAll(set, part []*x509.Certificate) bool {
	return !slices.ContainsFunc(part, func(certificate *x509.Certificate) bool {
		return !slices.ContainsFunc(set, certificate.Equal)
	})
}

func TestMakeMeshCAReplacesOneThatIstiodCannotUse(t *testing.T) {
	t.Parallel()

	ca := newDeviceCA(t)
	other := &meshCluster{}
	other.signedBy(t, ca)
	for name, damage := range map[string]func(secret map[string][]byte){
		"no key":            func(s map[string][]byte) { delete(s, "ca-key.pem") },
		"no certificate":    func(s map[string][]byte) { delete(s, "ca-cert.pem"); delete(s, "cert-chain.pem") },
		"no root CA":        func(s map[string][]byte) { delete(s, "root-cert.pem") },
		"the key of others": func(s map[string][]byte) { s["ca-key.pem"] = other.secret["ca-key.pem"] },
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			cluster := &meshCluster{}
			cluster.signedBy(t, ca)
			damage(cluster.secret)
			cluster.signedBy(t, ca)
			if len(cluster.requests) != 2 {
				t.Errorf("%d requests, want 2", len(cluster.requests))
			}
		})
	}
}

func TestMakeMeshCARefusesCertificatesThatDoNotFit(t *testing.T) {
	t.Parallel()

	ca, stranger := newDeviceCA(t), newDeviceCA(t)
	fits := func(t *testing.T, request []byte) []byte { return encodeCertificate(ca.sign(t, request)[0]) }
	root := encodeCertificate(ca.certificate.Raw)
	for name, test := range map[string]struct {
		answer func(t *testing.T, request []byte) []byte
		want   string
	}{
		"nothing":           {func(*testing.T, []byte) []byte { return nil }, "0 certificates came"},
		"without root CA":   {fits, "1 certificates came"},
		"not a certificate": {func(*testing.T, []byte) []byte { return []byte("no") }, "not only certificates"},
		"another key":       {func(*testing.T, []byte) []byte { return slices.Concat(root, root) }, "for another key"},
		"another root CA": {func(t *testing.T, r []byte) []byte {
			return slices.Concat(fits(t, r), encodeCertificate(stranger.certificate.Raw))
		}, "unknown authority"},
		"not a CA": {func(t *testing.T, r []byte) []byte {
			request, err := x509.ParseCertificateRequest(r)
			if err != nil {
				t.Fatal(err)
			}
			return slices.Concat(encodeCertificate(issue(t, ca, request.PublicKey, "leaf", day, false).Raw), root)
		}, "not for a CA"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			cluster := &meshCluster{}
			err := cluster.makeMeshCA(t, func(request []byte) ([]byte, error) { return test.answer(t, request), nil })
			if err == nil || !strings.Contains(err.Error(), test.want) {
				t.Errorf("makeMeshCA() = %v, want %q", err, test.want)
			}
			if cluster.secret != nil {
				t.Error("the Secret was written")
			}
		})
	}
}

// A kube-apiserver that does not answer is not a cluster without a mesh CA.
func TestMakeMeshCAReturnsTheErrorOfKubectl(t *testing.T) {
	t.Parallel()

	cluster := &meshCluster{err: errors.New("connection refused")}
	err := cluster.makeMeshCA(t, func([]byte) ([]byte, error) {
		t.Error("a certificate was requested")
		return nil, nil
	})
	if !errors.Is(err, cluster.err) {
		t.Fatalf("makeMeshCA() = %v, want %v", err, cluster.err)
	}

	cluster = &meshCluster{}
	ca := newDeviceCA(t)
	err = cluster.makeMeshCA(t, func(request []byte) ([]byte, error) {
		cluster.err = errors.New("connection refused")
		return slices.Concat(encodeCertificate(ca.sign(t, request)[0]), encodeCertificate(ca.certificate.Raw)), nil
	})
	if !errors.Is(err, cluster.err) {
		t.Fatalf("makeMeshCA() = %v, want %v", err, cluster.err)
	}
}

func TestRunMakesTheMeshCAInTheMachine(t *testing.T) {
	t.Parallel()

	machine, _ := testMachine(nil)
	var command []string
	machine.ask = func(ctx context.Context, answer answerFunc, program string, arguments ...string) error {
		command = append([]string{program}, arguments...)
		got, err := answer(ctx, &pem.Block{Bytes: []byte("request")})
		if want := slices.Concat(encodeCertificate([]byte("CA")), encodeCertificate([]byte("root"))); !bytes.Equal(got, want) {
			t.Errorf("answer = %s, want %s", got, want)
		}
		return err
	}
	cluster := &cluster{machine: machine, signMesh: func(_ context.Context, request []byte) ([][]byte, error) {
		if string(request) != "request" {
			t.Errorf("request = %q", request)
		}
		return [][]byte{[]byte("CA"), []byte("root")}, nil
	}}
	if _, err := cluster.makeMeshCA(t.Context()); err != nil {
		t.Fatal(err)
	}
	want := []string{
		"/usr/bin/systemd-run", "--machine=kubernetes", "--pipe", "--wait", "--quiet", "--collect",
		"--service-type=exec", "/usr/bin/sovereignite-drydock", "mesh-ca",
	}
	if !reflect.DeepEqual(command, want) {
		t.Errorf("command = %q, want %q", command, want)
	}
}
