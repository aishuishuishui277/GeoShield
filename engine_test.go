package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"
)

type fixture struct {
	mu        sync.Mutex
	countries map[string]string
	business  map[string]int
	ips       map[string]string
	v4, v6    *httptest.Server
	c         Config
	db        string
}

func setup(t *testing.T) *fixture {
	t.Helper()
	f := &fixture{countries: map[string]string{"native4": "Japan", "native6": "Japan", "warp": "Japan", "vps": "Japan"}, business: map[string]int{}, ips: map[string]string{"native4": "1.1.1.1", "native6": "2606:4700:4700::1111", "warp": "8.8.8.8", "vps": "9.9.9.9"}, db: filepath.Join(t.TempDir(), "results.db")}
	h := http.HandlerFunc(f.handle)
	// Both families must serve the same port, which can be occupied only on IPv6.
	var ipv6 net.Listener
	for attempt := 0; attempt < 12; attempt++ {
		f.v4 = httptest.NewServer(h)
		port := f.v4.Listener.Addr().(*net.TCPAddr).Port
		listener, err := net.Listen("tcp6", fmt.Sprintf("[::1]:%d", port))
		if err == nil {
			ipv6 = listener
			break
		}
		f.v4.Close()
		if !errors.Is(err, syscall.EADDRINUSE) {
			t.Fatal("IPv6 loopback fixture", err)
		}
	}
	if ipv6 == nil {
		t.Fatal("no common IPv4/IPv6 loopback test port")
	}
	t.Cleanup(f.v4.Close)
	f.v6 = httptest.NewUnstartedServer(h)
	f.v6.Listener.Close()
	f.v6.Listener = ipv6
	f.v6.Start()
	t.Cleanup(f.v6.Close)
	c := defaults()
	c.Metadata = false
	c.RecoverySeconds = 0
	c.Outlets = []Outlet{{Name: "native4", Role: "native", Kind: "direct", Family: 4, Source: "127.0.0.1"}, {Name: "native6", Role: "native", Kind: "direct", Family: 6, Source: "::1"}, {Name: "warp", Role: "candidate", Kind: "warp", Family: 4, Source: "127.0.0.2"}, {Name: "vps", Role: "candidate", Kind: "vps", Family: 4, Source: "127.0.0.3"}}
	for i := range c.Outlets {
		o := &c.Outlets[i]
		o.ExpectedIP = f.ips[o.Name]
		o.Country = "JP"
	}
	port := f.v4.Listener.Addr().(*net.TCPAddr).Port
	base := fmt.Sprintf("http://localhost:%d/", port)
	c.EchoBefore = base + "echo"
	c.EchoAfter = base + "trace"
	c.Probes = []Probe{{Name: "search", URL: base + "search", Kind: "search"}, {Name: "region", URL: base + "youtube", Kind: "youtube-region"}, {Name: "business", URL: base + "business", Kind: "custom", SuccessPath: "answer.text"}, {Name: "landing", URL: base + "landing", Kind: "landing"}}
	f.c = c
	return f
}
func (f *fixture) handle(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	host, _, _ := net.SplitHostPort(r.RemoteAddr)
	id := map[string]string{"127.0.0.1": "native4", "127.0.0.2": "warp", "127.0.0.3": "vps", "::1": "native6"}[host]
	ip, cc := f.ips[id], f.countries[id]
	if f.business[id] == -1 && r.URL.Path != "/echo" && r.URL.Path != "/trace" {
		w.WriteHeader(503)
		return
	}
	switch r.URL.Path {
	case "/echo":
		fmt.Fprint(w, ip)
	case "/trace":
		warp := "off"
		if id == "warp" {
			warp = "on"
		}
		fmt.Fprintf(w, "ip=%s\nloc=JP\ncolo=NRT\nh=localhost\nwarp=%s\n", ip, warp)
	case "/search":
		fmt.Fprintf(w, `<div id="search"><a href="/r"><h3>RFC result</h3></a></div><footer><span>%s</span><span>From your internet address</span></footer>`, cc)
	case "/youtube":
		fmt.Fprintf(w, `<script>ytcfg.set({"INNERTUBE_CONTEXT_GL":"%s"})</script>`, countries[cc])
	case "/business":
		if n := f.business[id]; n > 0 {
			w.WriteHeader(n)
			return
		}
		fmt.Fprint(w, `{"answer":{"text":"ready"}}`)
	case "/landing":
		fmt.Fprint(w, "Welcome")
	}
}
func (f *fixture) cycle(t *testing.T, cmd string) map[string]Sample {
	t.Helper()
	a := runner{f.c, f.db, func(o Outlet) route {
		return route{out: o, timeout: 2 * time.Second, lookup: func(ctx context.Context, network, host string) ([]netip.Addr, error) {
			if host != "localhost" {
				return nil, fmt.Errorf("unexpected fixture hostname")
			}
			ip := "127.0.0.1"
			if network == "ip6" {
				ip = "::1"
			}
			return []netip.Addr{netip.MustParseAddr(ip)}, nil
		}}
	}}
	out := map[string]Sample{}
	if e := a.cycle(context.Background(), cmd, "", cmd == "test", func(s Sample) error { out[s.Outlet] = s; return nil }); e != nil {
		t.Fatal(e)
	}
	return out
}
func evidence(t *testing.T, s Sample, name string) Evidence {
	t.Helper()
	for _, e := range s.Evidence {
		if e.Name == name {
			return e
		}
	}
	t.Fatal("missing", name)
	return Evidence{}
}
func eq(t *testing.T, got, want any) {
	t.Helper()
	if fmt.Sprint(got) != fmt.Sprint(want) {
		t.Fatalf("got %v, want %v", got, want)
	}
}
func TestDualStackAndDetection(t *testing.T) {
	for _, tc := range []struct{ name, v4, v6, s4, s6 string }{{"01-02 healthy v4 and v6", "Japan", "Japan", "HEALTHY", "HEALTHY"}, {"03 v6 mismatch", "Japan", "China", "HEALTHY", "GEO_MISMATCH"}, {"04 v4 mismatch", "China", "Japan", "GEO_MISMATCH", "HEALTHY"}, {"05 both mismatch", "China", "China", "GEO_MISMATCH", "GEO_MISMATCH"}} {
		t.Run(tc.name, func(t *testing.T) {
			f := setup(t)
			f.mu.Lock()
			f.countries["native4"] = tc.v4
			f.mu.Unlock()
			f.mu.Lock()
			f.countries["native6"] = tc.v6
			f.mu.Unlock()
			first := f.cycle(t, "scan")
			if tc.v4 == "China" {
				eq(t, first["native4"].Geo, "SUSPECTED")
			}
			z := f.cycle(t, "scan")
			eq(t, z["native4"].Geo, tc.s4)
			eq(t, z["native6"].Geo, tc.s6)
			for _, name := range []string{"native4", "native6"} {
				s := z[name]
				eq(t, s.Identity, "VERIFIED")
				ev := evidence(t, s, "search")
				h, _, _ := net.SplitHostPort(ev.Peer)
				eq(t, net.ParseIP(h).To4() != nil, name == "native4")
			}
		})
	}
}
func TestMonitorFallbackAndRecovery(t *testing.T) {
	f := setup(t)
	f.mu.Lock()
	f.countries["native4"] = "China"
	f.mu.Unlock()
	f.mu.Lock()
	f.countries["warp"] = "China"
	f.mu.Unlock()
	f.mu.Lock()
	f.business["warp"] = 503
	f.mu.Unlock()
	eq(t, len(f.cycle(t, "monitor")), 2)
	z := f.cycle(t, "monitor")
	eq(t, len(z), 4)
	t.Run("12-13-19 native mismatch triggers candidates including failing WARP", func(t *testing.T) {
		eq(t, z["native4"].Geo, "GEO_MISMATCH")
		eq(t, z["native6"].Geo, "HEALTHY")
		eq(t, evidence(t, z["warp"], "business").Status, "SERVICE_ERROR")
		eq(t, z["vps"].Recommended, []string{"search", "business"})
		if z["native4"].Timeline.Confirmed.IsZero() {
			t.Fatal("confirmation missing")
		}
	})
	t.Run("14 every candidate business fails", func(t *testing.T) {
		f.mu.Lock()
		f.business["warp"] = -1
		f.business["vps"] = -1
		f.mu.Unlock()
		r := f.cycle(t, "monitor")
		for _, name := range []string{"warp", "vps"} {
			eq(t, r[name].Identity, "VERIFIED")
			eq(t, evidence(t, r[name], "business").Status, "SERVICE_ERROR")
			eq(t, len(r[name].Recommended), 0)
		}
	})
	t.Run("15 recovery signs then confirmation", func(t *testing.T) {
		f.mu.Lock()
		f.countries["native4"] = "Japan"
		f.mu.Unlock()
		r := f.cycle(t, "monitor")
		eq(t, r["native4"].Geo, "RECOVERING")
		r = f.cycle(t, "monitor")
		eq(t, r["native4"].Geo, "HEALTHY")
		if r["native4"].Timeline.Recovered.IsZero() {
			t.Fatal("missing recovery")
		}
	})
}
func TestProbeIsolation(t *testing.T) {
	f := setup(t)
	f.mu.Lock()
	f.business["native4"] = 429
	f.mu.Unlock()
	z := f.cycle(t, "scan")
	s := z["native4"]
	eq(t, s.Geo, "HEALTHY")
	eq(t, evidence(t, s, "business").Status, "RATE_LIMITED")
	eq(t, evidence(t, s, "landing").Status, "UNKNOWN")
	t.Run("09-10-11-17 auth rate limit and independent observations", func(t *testing.T) {
		f.mu.Lock()
		f.business["native4"] = 401
		f.mu.Unlock()
		s = f.cycle(t, "scan")["native4"]
		eq(t, evidence(t, s, "business").Status, "AUTH_REQUIRED")
		eq(t, evidence(t, s, "search").Status, "AVAILABLE")
		eq(t, s.Geo, "HEALTHY")
	})
	t.Run("18 unexpected public IP", func(t *testing.T) {
		f.mu.Lock()
		f.ips["native4"] = "8.8.4.4"
		f.mu.Unlock()
		s = f.cycle(t, "scan")["native4"]
		eq(t, s.Identity, "MISMATCH")
		eq(t, s.Geo, "UNKNOWN")
		eq(t, evidence(t, s, "search").Status, "AVAILABLE")
	})
}
func TestProcessHelper(t *testing.T) {
	if os.Getenv("GEOSHIELD_TEST_ENTRY") != "1" {
		return
	}
	i := 0
	for i < len(os.Args) && os.Args[i] != "--" {
		i++
	}
	if e := run(context.Background(), os.Args[i+1:], os.Stdout); e != nil {
		fmt.Fprintln(os.Stderr, e)
		os.Exit(1)
	}
	os.Exit(0)
}
func TestRestartAndReport(t *testing.T) {
	f := setup(t)
	f.mu.Lock()
	f.countries["native4"] = "China"
	f.mu.Unlock()
	f.c.Outlets = f.c.Outlets[:1]
	cfg := filepath.Join(t.TempDir(), "config.json")
	b, _ := json.Marshal(f.c)
	os.WriteFile(cfg, b, 0600)
	call := func(args ...string) []byte {
		t.Helper()
		cmd := exec.Command(os.Args[0], append([]string{"-test.run=TestProcessHelper", "--"}, args...)...)
		cmd.Env = append(os.Environ(), "GEOSHIELD_TEST_ENTRY=1")
		out, e := cmd.CombinedOutput()
		if e != nil {
			t.Fatal(string(out), e)
		}
		return out
	}
	call("scan", "--config", cfg, "--db", f.db)
	call("monitor", "--once", "--config", cfg, "--db", f.db)
	t.Run("16 new process resumes incident", func(t *testing.T) {
		if !bytes.Contains(call("status", "--db", f.db), []byte("GEO_MISMATCH")) {
			t.Fatal("lost state")
		}
	})
	t.Run("20 raw JSON and readable report distinguish network failure", func(t *testing.T) {
		f.c.Outlets[0].Source = "192.0.2.254"
		b, _ := json.Marshal(f.c)
		os.WriteFile(cfg, b, 0600)
		call("scan", "--config", cfg, "--db", f.db)
		out := call("report", "--db", f.db)
		lines := strings.Split(strings.TrimSpace(string(out)), "\n")
		eq(t, len(lines), 3)
		for i, want := range []string{"NETWORK_ERROR", "GEO_MISMATCH", "SUSPECTED"} {
			var s Sample
			if e := json.Unmarshal([]byte(lines[i]), &s); e != nil {
				t.Fatal(e)
			}
			eq(t, s.Geo, want)
		}
	})
}
