package main

import (
	"bufio"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestNetworkStages(t *testing.T) {
	r := route{out: Outlet{Family: 4}, timeout: 40 * time.Millisecond}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, q *http.Request) { <-q.Context().Done() }))
	defer srv.Close()
	t.Run("06 single response timeout", func(t *testing.T) {
		ev := r.fetch(context.Background(), Probe{URL: srv.URL})
		eq(t, ev.Status, "NETWORK_ERROR")
		eq(t, ev.Stages["http"], "failed")
	})
	t.Run("07 isolated DNS error", func(t *testing.T) {
		r.lookup = func(context.Context, string, string) ([]netip.Addr, error) {
			return nil, &net.DNSError{Err: "fixture NXDOMAIN", Name: "test.invalid"}
		}
		ev := r.fetch(context.Background(), Probe{URL: "https://test.invalid/"})
		eq(t, ev.Stages["dns"], "failed")
		eq(t, ev.Stages["tcp"], "not tested")
	})
	t.Run("08 TLS trust failure", func(t *testing.T) {
		s := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
		defer s.Close()
		ev := r.fetch(context.Background(), Probe{URL: s.URL})
		eq(t, ev.Stages["tls"], "failed")
		eq(t, ev.Code, 0)
	})
	t.Run("TCP refused", func(t *testing.T) {
		l, e := net.Listen("tcp4", "127.0.0.1:0")
		if e != nil {
			t.Fatal(e)
		}
		addr := l.Addr().String()
		l.Close()
		ev := r.fetch(context.Background(), Probe{URL: "http://" + addr})
		eq(t, ev.Stages["tcp"], "failed")
	})
}

// The mock proxy forwards one tunnel and records the requested ATYP / CONNECT authority.
func proxyOnce(t *testing.T, kind string, targets chan<- string) string {
	l, e := net.Listen("tcp4", "127.0.0.1:0")
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(func() { l.Close() })
	go func() {
		conn, e := l.Accept()
		if e != nil {
			return
		}
		defer conn.Close()
		conn.SetDeadline(time.Now().Add(3 * time.Second))
		var dst string
		if kind == "http" {
			q, e := http.ReadRequest(bufio.NewReader(conn))
			if e != nil || q.Method != "CONNECT" {
				return
			}
			dst = q.Host
		} else {
			var h [4]byte
			if _, e = io.ReadFull(conn, h[:2]); e != nil {
				return
			}
			methods := make([]byte, h[1])
			io.ReadFull(conn, methods)
			conn.Write([]byte{5, 0})
			if _, e = io.ReadFull(conn, h[:]); e != nil {
				return
			}
			sz := 4
			if h[3] == 4 {
				sz = 16
			} else if h[3] != 1 {
				return
			}
			buf := make([]byte, sz+2)
			if _, e = io.ReadFull(conn, buf); e != nil {
				return
			}
			dst = net.JoinHostPort(net.IP(buf[:sz]).String(), fmt.Sprint(binary.BigEndian.Uint16(buf[sz:])))
		}
		targets <- dst
		upstream, e := net.DialTimeout("tcp", dst, time.Second)
		if e != nil {
			return
		}
		defer upstream.Close()
		if kind == "http" {
			io.WriteString(conn, "HTTP/1.1 200 OK\r\n\r\n")
		} else {
			conn.Write([]byte{5, 0, 0, 1, 0, 0, 0, 0, 0, 0})
		}
		go io.Copy(upstream, conn)
		io.Copy(conn, upstream)
	}()
	return kind + "://" + l.Addr().String()
}
func TestProxyPathFamilyAndTLS(t *testing.T) {
	for _, kind := range []string{"http", "socks5"} {
		for _, fam := range []int{4, 6} {
			t.Run(fmt.Sprintf("%s/v%d", kind, fam), func(t *testing.T) {
				gotSNI := make(chan string, 1)
				srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, q *http.Request) {
					gotSNI <- q.TLS.ServerName
					fmt.Fprint(w, `{"answer":{"text":"ready"}}`)
				}))
				host := "127.0.0.1"
				if fam == 6 {
					host = "::1"
					srv.Listener.Close()
					l, e := net.Listen("tcp6", "[::1]:0")
					if e != nil {
						t.Fatal(e)
					}
					srv.Listener = l
				}
				srv.StartTLS()
				defer srv.Close()
				pool := x509.NewCertPool()
				pool.AddCert(srv.Certificate())
				target := make(chan string, 1)
				r := route{out: Outlet{Kind: kind, Family: fam, Proxy: proxyOnce(t, kind, target)}, timeout: 2 * time.Second, tlsConfig: &tls.Config{RootCAs: pool}, lookup: func(ctx context.Context, network, q string) ([]netip.Addr, error) {
					eq(t, network, fmt.Sprintf("ip%d", fam))
					return []netip.Addr{netip.MustParseAddr(host)}, nil
				}}
				port := srv.Listener.Addr().(*net.TCPAddr).Port
				ev := r.fetch(context.Background(), Probe{Name: "test", URL: fmt.Sprintf("https://example.com:%d/", port), Kind: "custom", SuccessPath: "answer.text"})
				if ev.Status != "AVAILABLE" {
					t.Fatal(ev.Detail, ev.Stages)
				}
				eq(t, <-target, net.JoinHostPort(host, fmt.Sprint(port)))
				eq(t, <-gotSNI, "example.com")
				eq(t, ev.Stages["proxy"], "ok")
			})
		}
	}
}
func TestNegativeEvidenceAndSecrets(t *testing.T) {
	cases := []struct {
		name           string
		probe          Probe
		code           int
		raw, loc, want string
	}{
		{"ambiguous generic 403", Probe{}, 403, "forbidden", "", "HTTP_ERROR"},
		{"region reason", Probe{}, 400, `{"error":{"message":"User location is not supported for the API use."}}`, "", "REGION_RESTRICTED"},
		{"permission reason", Probe{}, 403, `{"error":{"status":"PERMISSION_DENIED"}}`, "", "PERMISSION_DENIED"},
		{"consent redirect", Probe{}, 302, "", "https://consent.google.com/", "UNKNOWN"},
		{"login redirect", Probe{}, 302, "", "https://accounts.google.com/", "AUTH_REQUIRED"},
		{"missing JSON", Probe{Kind: "custom", SuccessPath: "data.0.text"}, 200, `{"error":"ok"}`, "", "UNKNOWN"},
		{"public landing", Probe{Kind: "landing"}, 200, "welcome", "", "UNKNOWN"},
		{"unrelated country in results", Probe{Kind: "search"}, 200, "<article>China</article><footer>From your internet address</footer>", "", "UNKNOWN"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			e := Evidence{Status: "UNKNOWN", Code: c.code, Raw: c.raw, Location: c.loc}
			classify(&e, c.probe)
			eq(t, e.Status, c.want)
			eq(t, e.Country, "")
		})
	}
	t.Setenv("GSH_TEST_KEY", "SYNTHETIC-TEST-SECRET")
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != "POST" || r.Header.Get("X-Test") != "SYNTHETIC-TEST-SECRET" {
			w.WriteHeader(401)
			return
		}
		fmt.Fprint(w, `{"data":[{"text":"ok SYNTHETIC-TEST-SECRET"}]}`)
	}))
	defer srv.Close()
	pool := x509.NewCertPool()
	pool.AddCert(srv.Certificate())
	r := route{out: Outlet{Family: 4}, timeout: time.Second, tlsConfig: &tls.Config{RootCAs: pool}}
	e := r.fetch(context.Background(), Probe{URL: srv.URL, Kind: "custom", Method: "POST", Body: "{}", Header: "X-Test", SecretEnv: "GSH_TEST_KEY", SuccessPath: "data.0.text"})
	eq(t, e.Status, "AVAILABLE")
	if strings.Contains(fmt.Sprint(e), "SYNTHETIC-TEST-SECRET") {
		t.Fatal("secret in evidence")
	}
}
func TestSourceSpecificityAndHistory(t *testing.T) {
	f := filepath.Join(t.TempDir(), "geo.csv")
	os.WriteFile(f, []byte("# mock\n203.0.0.0/16,US,,,\n203.0.113.0/24,JP,,,\n"), 0600)
	prefix, c, e := localFeed(f, "203.0.113.12")
	if e != nil {
		t.Fatal(e)
	}
	eq(t, prefix, "203.0.113.0/24")
	eq(t, c, "JP")
	cfg := defaults()
	cfg.RecoverySeconds = 900
	cfg.RecoveryRounds = 2
	now := time.Now()
	prev := Incident{Active: true}
	var s Sample
	for i, sec := range []int{0, 60, 901} {
		s = Sample{Geo: "MATCH", Started: now.Add(time.Duration(sec) * time.Second)}
		transition(&s, prev, cfg)
		prev = s.Timeline
		if i < 2 {
			eq(t, s.Geo, "RECOVERING")
		} else {
			eq(t, s.Geo, "HEALTHY")
		}
	}
	s = Sample{Role: "candidate", IP: "9.9.9.9", Identity: "VERIFIED", Available: []string{"service"}}
	recommendation(&s, map[string]Sample{"native": {Identity: "VERIFIED", Evidence: []Evidence{{Name: "echo-before", Code: 200, Raw: s.IP}}}})
	eq(t, len(s.Recommended), 0)
}
