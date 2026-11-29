package main

import (
	"context"
	"net/netip"
	"path/filepath"
	"testing"
	"time"
)

func sandboxFixture(t *testing.T) (*fixture, *sandboxGateway) {
	t.Helper()
	f := setup(t)
	f.c.Sandbox = &SandboxPolicy{Primary: "native4", Operations: []string{"business", "search"}}
	r := runner{f.c, f.db, func(o Outlet) route {
		return route{out: o, timeout: 2 * time.Second, lookup: func(_ context.Context, network, host string) ([]netip.Addr, error) {
			if host != "localhost" {
				t.Fatal(host)
			}
			if network == "ip6" {
				return []netip.Addr{netip.IPv6Loopback()}, nil
			}
			return []netip.Addr{netip.MustParseAddr("127.0.0.1")}, nil
		}}
	}}
	g, err := newGateway(r)
	if err != nil {
		t.Fatal(err)
	}
	closeServer, err := g.listen(context.Background(), filepath.Join(t.TempDir(), "io", "s"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(closeServer)
	return f, g
}
func TestSandboxRealEntrySwitchAndRollback(t *testing.T) {
	for _, cut := range []bool{false, true} {
		f, g := sandboxFixture(t)
		f.business["native4"] = 503
		sampled := f.cycle(t, "test")
		events := []string{}
		err := g.reconcile(context.Background(), "business", sampled, true, func(ev switchEvent) error {
			events = append(events, ev.Action)
			if cut && ev.Action == "entry_before" && ev.To == "native6" {
				f.mu.Lock()
				f.business["native6"] = 503
				f.mu.Unlock()
			}
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
		want := "native6"
		if cut {
			want = "warp"
			eq(t, events, []string{"entry_before", "trial_failed", "rolled_back", "entry_before", "committed"})
		}
		s, err := g.throughEntry(context.Background(), "business")
		if err != nil {
			t.Fatal(err)
		}
		eq(t, s.IP, f.ips[want])
		eq(t, usable(s, "business"), true)
		eq(t, g.active("search"), "native4")
	}
}
func TestSandboxKeepsWorkingAndUnknown(t *testing.T) {
	f, g := sandboxFixture(t)
	sampled := f.cycle(t, "test")
	emit := func(e switchEvent) error { t.Fatalf("unexpected switch %+v", e); return nil }
	if err := g.reconcile(context.Background(), "business", sampled, true, emit); err != nil {
		t.Fatal(err)
	}
	s := sampled["native4"]
	s.Geo = "SUSPECTED"
	s.Evidence = nil
	s.FailedOperations = nil
	sampled["native4"] = s
	if err := g.reconcile(context.Background(), "business", sampled, true, emit); err != nil {
		t.Fatal(err)
	}
	eq(t, g.active("business"), "native4")
}
func TestSandboxAllFailedAndDisabled(t *testing.T) {
	f, g := sandboxFixture(t)
	for _, o := range f.c.Outlets {
		f.business[o.Name] = 503
	}
	samples := f.cycle(t, "test")
	var events []string
	if err := g.reconcile(context.Background(), "business", samples, true, func(e switchEvent) error { events = append(events, e.Action); return nil }); err != nil {
		t.Fatal(err)
	}
	eq(t, events, []string{"no_usable_alternative"})
	eq(t, g.active("business"), "native4")
	f.c.Outlets[0].Disabled = true
	_, err := newGateway(runner{c: f.c})
	if err == nil {
		t.Fatal("accepted disabled primary")
	}
	eq(t, len(f.cycle(t, "test")), 3)
}
func TestMusicPageEvidence(t *testing.T) {
	for _, row := range []struct{ body, status string }{
		{"<title>YouTube Music is not available in your area</title>", "REGION_RESTRICTED"},
		{"<title>YouTube Music</title><script>WEB_REMIX</script><ytmusic-app>", "AVAILABLE"},
		{"<title>YouTube Music</title>", "UNKNOWN"},
		{"<title>Sign in</title><script>WEB_REMIX ytmusic-app</script>", "UNKNOWN"},
	} {
		e := Evidence{Raw: row.body, Code: 200, Status: "UNKNOWN"}
		classify(&e, Probe{Kind: "youtube-music"})
		eq(t, e.Status, row.status)
	}
}
