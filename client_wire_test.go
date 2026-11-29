package main

import (
	"bufio"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// Run a fresh process with a dedicated CA in the existing isolated network fixture.
func TestClientHeldTLS(t *testing.T) {
	if os.Getenv("GEOSHIELD_FEED_REPLAY") == "" {
		t.Skip("isolated network fixture required")
	}
	if os.Getenv("GEOSHIELD_TLS_CHILD") == "" {
		cmd := exec.Command(os.Args[0], "-test.run=^TestClientHeldTLS$", "-test.v")
		cmd.Env = append(os.Environ(), "GEOSHIELD_TLS_CHILD=1")
		b, err := cmd.CombinedOutput()
		t.Log(string(b))
		if err != nil {
			t.Fatal(err)
		}
		return
	}
	dir := t.TempDir()
	os.Chmod(dir, 0700)
	key, e := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if e != nil {
		t.Fatal(e)
	}
	tpl := &x509.Certificate{SerialNumber: big.NewInt(5), Subject: pkix.Name{CommonName: "isolated trial"}, DNSNames: []string{"cloudflare-dns.com", "example.com", "outside.example.com", "gemini.google.com"}, IsCA: true, BasicConstraintsValid: true, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	der, e := x509.CreateCertificate(rand.Reader, tpl, tpl, &key.PublicKey, key)
	if e != nil {
		t.Fatal(e)
	}
	ca := filepath.Join(dir, "ca.pem")
	if e = os.WriteFile(ca, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0600); e != nil {
		t.Fatal(e)
	}
	t.Setenv("SSL_CERT_FILE", ca)
	l, e := net.Listen("tcp4", "1.1.1.1:443")
	if e != nil {
		t.Fatal(e)
	}
	dnsSources := make(chan string, 10)
	srv := http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/dns-query" {
			dnsSources <- r.URL.Query().Get("name") + " " + r.RemoteAddr
			ip := "1.1.1.1"
			if r.URL.Query().Get("name") == "blocked.example.com" {
				ip = "127.0.0.1"
			}
			json.NewEncoder(w).Encode(map[string]any{"Answer": []map[string]any{{"Type": 1, "Data": ip}}})
			return
		}
		fmt.Fprint(w, r.RemoteAddr)
	})}
	go srv.Serve(tls.NewListener(l, &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}}}))
	defer srv.Close()
	pass := "wire-test-password"
	pw := filepath.Join(dir, "pw")
	os.WriteFile(pw, []byte(pass), 0600)
	c := defaults()
	c.Sandbox = &SandboxPolicy{Client: &ClientPolicy{Socket: filepath.Join(dir, "client.sock"), PasswordFile: pw, NativeOutlets: []string{"A"}, Domains: map[string]string{"example.com": "app", "blocked.example.com": "app", "geosite:google": "app"}}}
	g := &sandboxGateway{runner: runner{c: c, routeFor: func(o Outlet) route { return route{out: o, timeout: 4 * time.Second} }}, selected: map[string]string{}, outlets: map[string]Outlet{}, clientPaths: map[string]verifiedPath{}}
	m := &poolManager{g: g}
	g.pool = m
	for i, n := range []string{"A", "B"} {
		g.outlets[n] = Outlet{Name: n, Kind: "direct", Interface: "lo", Source: fmt.Sprintf("127.0.0.%d", i+2), Family: 4}
	}
	stop, e := g.listenClient(context.Background())
	if e != nil {
		t.Fatal(e)
	}
	defer stop()
	selectVerified := func(n string) {
		m.publish([]string{"app"}, n)
		g.mu.Lock()
		g.clientPaths["app"] = verifiedPath{n, "1.1.1.1", time.Now().Add(time.Minute)}
		g.mu.Unlock()
	}
	open := func(host string, want int) net.Conn {
		raw, e := net.Dial("unix", c.Sandbox.Client.Socket)
		if e != nil {
			t.Fatal(e)
		}
		raw.SetDeadline(time.Now().Add(5 * time.Second))
		fmt.Fprintf(raw, "CONNECT %s:443 HTTP/1.1\r\nHost: %s:443\r\nProxy-Authorization: Basic %s\r\n\r\n", host, host, base64.StdEncoding.EncodeToString([]byte("geo:"+pass)))
		resp, e := http.ReadResponse(bufio.NewReader(raw), &http.Request{Method: "CONNECT"})
		if e != nil || resp.StatusCode != want {
			t.Fatalf("CONNECT wanted %d, got %v %v", want, resp, e)
		}
		if want != 200 {
			raw.Close()
			return nil
		}
		return tls.Client(raw, &tls.Config{ServerName: host})
	}
	seen := func(conn net.Conn) string {
		fmt.Fprint(conn, "GET / HTTP/1.1\r\nHost: example.com\r\n\r\n")
		r, e := http.ReadResponse(bufio.NewReader(conn), nil)
		if e != nil {
			t.Fatal(e)
		}
		b, e := io.ReadAll(r.Body)
		r.Body.Close()
		if e != nil {
			t.Fatal(e)
		}
		return string(b)
	}
	// An ordinary hostname works through the bound native even with no verified protected path.
	ordinary := open("outside.example.com", 200)
	if !strings.HasPrefix(seen(ordinary), "127.0.0.2:") {
		t.Fatal("ordinary traffic lost native source")
	}
	ordinary.Close()
	checkDNS := func(name, ip string) {
		t.Helper()
		select {
		case got := <-dnsSources:
			if !strings.HasPrefix(got, name+" "+ip+":") {
				t.Fatalf("unexpected resolver-side source %q", got)
			}
			t.Log("DoH resolver observed", got)
		case <-time.After(time.Second):
			t.Fatal("missing DoH request", name)
		}
	}
	checkDNS("outside.example.com", "127.0.0.2")
	open("gemini.google.com", 503)
	open("example.com", 503)
	selectVerified("A")
	a := open("example.com", 200)
	defer a.Close()
	before := seen(a)
	checkDNS("example.com", "127.0.0.2")
	selectVerified("B")
	b := open("gemini.google.com", 200)
	defer b.Close()
	newAddr := seen(b)
	checkDNS("gemini.google.com", "127.0.0.3")
	after := seen(a)
	if before != after || !strings.HasPrefix(before, "127.0.0.2:") || !strings.HasPrefix(newAddr, "127.0.0.3:") {
		t.Fatal(before, after, newAddr)
	}
	open("blocked.example.com", 502)
	open("1.1.1.1", 403)
	t.Log("controlled TLS peer old/new/old-after-commit", before, newAddr, after)
}
