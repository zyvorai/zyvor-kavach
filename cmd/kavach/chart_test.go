// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0
package main

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/pem"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/zyvorai/zyvor-kavach/internal/edr"
)

func helmTemplate(t *testing.T, sets ...string) map[string]string {
	t.Helper()
	if _, err := exec.LookPath("helm"); err != nil {
		t.Skip("helm not installed")
	}
	args := []string{"template", "kavach", "../../helm/kavach", "-n", "kavach-system"}
	for _, s := range sets {
		args = append(args, "--set", s)
	}
	out, err := exec.Command("helm", args...).CombinedOutput()
	if err != nil {
		t.Fatalf("helm %v: %v\n%s", args, err, out)
	}
	docs := map[string]string{}
	for _, d := range strings.Split(string(out), "\n---") {
		kind := regexp.MustCompile(`(?m)^kind: (\S+)`).FindStringSubmatch(d)
		name := regexp.MustCompile(`(?m)^  name: (\S+)`).FindStringSubmatch(d)
		if kind != nil && name != nil {
			docs[kind[1]+"/"+name[1]] = d
		}
	}
	return docs
}

// The CA the agent mounts: which Secret and key become /run/server-ca/ca.crt, and what -ca points at.
func agentCA(t *testing.T, docs map[string]string) (secret, key, flag string) {
	t.Helper()
	ds := docs["DaemonSet/kavach-agent"]
	if m := regexp.MustCompile(`- -ca\n\s+- (\S+)`).FindStringSubmatch(ds); m != nil {
		flag = m[1]
	}
	if m := regexp.MustCompile(`- name: server-ca\n\s+secret:\n\s+secretName: "([^"]+)"\n\s+items: \[\{key: "([^"]+)", path: ca.crt\}\]`).FindStringSubmatch(ds); m != nil {
		secret, key = m[1], m[2]
	}
	return
}

func secretValue(t *testing.T, doc, key string) []byte {
	t.Helper()
	m := regexp.MustCompile(`(?m)^  ` + regexp.QuoteMeta(key) + `: (\S+)$`).FindStringSubmatch(doc)
	if m == nil {
		t.Fatalf("no %s in secret", key)
	}
	b, err := base64.StdEncoding.DecodeString(m[1])
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// get calls a server holding certPEM/keyPEM under the in-cluster Service name, trusting caPEM as the agent does.
func get(t *testing.T, caPEM, certPEM, keyPEM []byte) error {
	t.Helper()
	pair, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	srv.TLS = &tls.Config{Certificates: []tls.Certificate{pair}}
	srv.StartTLS()
	defer srv.Close()
	ca := ""
	if caPEM != nil {
		ca = filepath.Join(t.TempDir(), "ca.crt")
		if err := os.WriteFile(ca, caPEM, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	client, err := edr.NewMutualTLSClient(ca, "", "")
	if err != nil {
		t.Fatal(err)
	}
	client.Transport.(*http.Transport).DialContext = func(ctx context.Context, network, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, network, srv.Listener.Addr().String())
	}
	resp, err := client.Get("https://kavach.kavach-system.svc:30899/healthz")
	if err == nil {
		resp.Body.Close()
	}
	return err
}

func TestChartDefaultAgentVerifiesServer(t *testing.T) {
	docs := helmTemplate(t)
	secret, key, flag := agentCA(t, docs)
	if secret != "kavach-server-tls" || key != "ca.crt" || flag != "/run/server-ca/ca.crt" {
		t.Fatalf("agent CA: secret=%q key=%q -ca %q", secret, key, flag)
	}
	if !strings.Contains(docs["Deployment/kavach"], `secretName: "kavach-server-tls"`) {
		t.Fatal("server does not serve the minted Secret")
	}
	s := docs["Secret/kavach-server-tls"]
	ca, crt, k := secretValue(t, s, "ca.crt"), secretValue(t, s, "tls.crt"), secretValue(t, s, "tls.key")
	if err := get(t, ca, crt, k); err != nil {
		t.Fatalf("agent cannot verify the server: %v", err)
	}
	if err := get(t, nil, crt, k); err == nil {
		t.Fatal("accepted without the CA: verification is off")
	}
}

func TestChartAgentCAByMode(t *testing.T) {
	mtls := []string{"mtls.mode=optional", "mtls.secretName=m"}
	for _, c := range []struct {
		name              string
		sets              []string
		secret, key, flag string
	}{
		{"existing secret", []string{"tls.existingSecret=mine"}, "mine", "tls.crt", "/run/server-ca/ca.crt"},
		{"existing secret with CA", []string{"tls.existingSecret=mine", "tls.caKey=ca.crt"}, "mine", "ca.crt", "/run/server-ca/ca.crt"},
		{"setura", []string{"seturaGateway.enabled=true"}, "kavach-tls", "ca.crt", "/run/server-ca/ca.crt"},
		{"mtls, minted cert", mtls, "kavach-server-tls", "ca.crt", "/run/server-ca/ca.crt"},
		{"mtls, existing secret", append([]string{"tls.existingSecret=mine"}, mtls...), "", "", "/run/mtls/ca.crt"},
		{"mtls, other server", append([]string{"agent.server=https://edr.example"}, mtls...), "", "", "/run/mtls/ca.crt"},
		{"no TLS", []string{"tls.enabled=false"}, "", "", ""},
	} {
		t.Run(c.name, func(t *testing.T) {
			docs := helmTemplate(t, c.sets...)
			secret, key, flag := agentCA(t, docs)
			if secret != c.secret || key != c.key || flag != c.flag {
				t.Fatalf("agent CA: secret=%q key=%q -ca %q", secret, key, flag)
			}
			if _, minted := docs["Secret/kavach-server-tls"]; minted != (c.secret == "kavach-server-tls" || c.name == "mtls, other server") {
				t.Fatalf("minted=%v", minted)
			}
		})
	}
}

// tls.existingSecret often has only tls.crt and tls.key. Trusting tls.crt works for a self-signed certificate and
// for one signed by a private CA, and still checks the name.
func TestAgentTrustsServerCertificateItself(t *testing.T) {
	newKey := func() *ecdsa.PrivateKey {
		k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		return k
	}
	tmpl := func(cn string, isCA bool, names ...string) *x509.Certificate {
		return &x509.Certificate{SerialNumber: big.NewInt(time.Now().UnixNano()), Subject: pkix.Name{CommonName: cn},
			NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), DNSNames: names,
			IsCA: isCA, BasicConstraintsValid: true}
	}
	issue := func(c, parent *x509.Certificate, pub *ecdsa.PublicKey, signer *ecdsa.PrivateKey) []byte {
		der, err := x509.CreateCertificate(rand.Reader, c, parent, pub, signer)
		if err != nil {
			t.Fatal(err)
		}
		return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	}
	keyPEM := func(k *ecdsa.PrivateKey) []byte {
		der, err := x509.MarshalECPrivateKey(k)
		if err != nil {
			t.Fatal(err)
		}
		return pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: der})
	}
	name := "kavach.kavach-system.svc"

	k := newKey()
	self := tmpl("kavach", true, name) // what `openssl req -x509` writes
	crt := issue(self, self, &k.PublicKey, k)
	if err := get(t, crt, crt, keyPEM(k)); err != nil {
		t.Fatalf("self-signed: %v", err)
	}

	caKey, leafKey := newKey(), newKey()
	ca := tmpl("private CA", true)
	leaf := issue(tmpl("kavach", false, name), ca, &leafKey.PublicKey, caKey)
	if err := get(t, leaf, leaf, keyPEM(leafKey)); err != nil {
		t.Fatalf("CA-signed, leaf trusted: %v", err)
	}

	other := tmpl("kavach", true, "elsewhere")
	wrong := issue(other, other, &k.PublicKey, k)
	if err := get(t, wrong, wrong, keyPEM(k)); err == nil {
		t.Fatal("accepted a certificate without the Service name")
	}
}

func TestAgentHostPrefersNodeName(t *testing.T) {
	t.Setenv("NODE_NAME", "worker-1")
	if got := agentHost(); got != "worker-1" {
		t.Fatalf("got %q", got)
	}
	t.Setenv("NODE_NAME", "")
	h, _ := os.Hostname()
	if got := agentHost(); got != h {
		t.Fatalf("got %q, want hostname %q", got, h)
	}
}

func TestChartGivesAgentsOnlyTheIngestToken(t *testing.T) {
	for _, c := range []struct {
		sets           []string
		server, agents string
	}{
		{nil, "kavach-auth", "kavach-ingest"},
		{[]string{"auth.existingSecret=mine"}, "mine", "kavach-ingest"},
		{[]string{"ingest.existingSecret=theirs"}, "kavach-auth", "theirs"},
		{[]string{"ingest=null"}, "kavach-auth", "kavach-ingest"},
	} {
		docs := helmTemplate(t, c.sets...)
		ds := docs["DaemonSet/kavach-agent"]
		if !strings.Contains(ds, "name: "+c.agents+"\n") || strings.Contains(ds, c.server) {
			t.Errorf("%v: the DaemonSet must reference %s and never %s", c.sets, c.agents, c.server)
		}
		dep := docs["Deployment/kavach"]
		if !regexp.MustCompile(`KAVACH_INGEST_TOKEN\s+valueFrom:\s+secretKeyRef:\s+name: ` + c.agents + `\n`).MatchString(dep) {
			t.Errorf("%v: the server does not get the ingest token from %s", c.sets, c.agents)
		}
		generated := docs["Secret/kavach-ingest"] != ""
		if generated != (c.agents == "kavach-ingest") {
			t.Errorf("%v: kavach-ingest rendered = %v", c.sets, generated)
		}
	}
}
