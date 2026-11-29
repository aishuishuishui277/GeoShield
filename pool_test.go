package main

import (
	"context"
	"io"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

func groupedFixture(t *testing.T) (*fixture, *sandboxGateway, *poolManager) {
	f, g := sandboxFixture(t)
	p := f.c.Probes[0]
	p.Name = "second search"
	f.c.Probes = append(f.c.Probes, p)
	pol := PoolPolicy{Mode: "strict", Target: "JP", FailureRounds: 2, RecoveryRounds: 2, RecoverySeconds: 1, ReturnToPrimary: true, Groups: [][]string{{"search", p.Name}}}
	f.c.Sandbox = &SandboxPolicy{Primary: "native4", Operations: []string{"search", p.Name}, Pool: &pol}
	g.runner.c = f.c
	g.probes[p.Name] = p
	g.selected[p.Name] = "native4"
	m, err := newPool(g, pol)
	if err != nil {
		t.Fatal(err)
	}
	g.pool = m
	return f, g, m
}
func TestPoolGroupPublicationAndRecovery(t *testing.T) {
	f, g, m := groupedFixture(t)
	ctx := context.Background()
	quiet := func(any) error { return nil }
	step := func() {
		t.Helper()
		if err := m.step(ctx, f.cycle(t, "test"), quiet); err != nil {
			t.Fatal(err)
		}
	}
	f.business["native4"] = -1
	step()
	eq(t, g.active("search"), "native4")
	samples := f.cycle(t, "test")
	original := g.runner.routeFor
	started, resume := make(chan struct{}), make(chan struct{})
	var once sync.Once
	g.runner.routeFor = func(o Outlet) route {
		r := original(o)
		if o.Name == "native6" {
			lookup := r.lookup
			r.lookup = func(c context.Context, n, h string) ([]netip.Addr, error) {
				once.Do(func() { close(started); <-resume })
				return lookup(c, n, h)
			}
		}
		return r
	}
	done := make(chan error, 1)
	go func() { done <- m.step(ctx, samples, quiet) }()
	select {
	case <-started:
	case <-time.After(4 * time.Second):
		t.Fatal("no trial")
	}
	for _, op := range m.groups[0] {
		s, err := g.throughEntry(ctx, op)
		if err != nil {
			t.Fatal(err)
		}
		eq(t, s.Outlet, "native4")
	}
	close(resume)
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	for _, op := range m.groups[0] {
		eq(t, g.active(op), "native6")
	}
	g.runner.routeFor = original
	g2, err := newGateway(g.runner)
	if err != nil {
		t.Fatal(err)
	}
	g2.pool.restore(ctx)
	eq(t, g2.active("search"), "native6")
	f.business["native4"] = 0
	step()
	eq(t, g.active("search"), "native6")
	time.Sleep(1050 * time.Millisecond)
	step()
	eq(t, g.active("search"), "native4")
	eq(t, g.active("second search"), "native4")
	if err := poolReport(g.runner.db, io.Discard, 1); err != nil {
		t.Fatal(err)
	}
	os.WriteFile(m.stateFile, []byte("{"), 0600)
	fresh, err := newGateway(g.runner)
	if err != nil {
		t.Fatal(err)
	}
	fresh.pool.restore(ctx)
	eq(t, fresh.active("search"), "native4")
}
func TestPoolPolicyAndSpareBudget(t *testing.T) {
	f, _, m := groupedFixture(t)
	s := f.cycle(t, "test")["native4"]
	cc, _, _ := m.country(s, "search")
	eq(t, cc, "JP")
	for i := range s.Evidence {
		if s.Evidence[i].Country != "" {
			s.Evidence[i].Country = "US"
		}
	}
	cc, _, _ = m.country(s, "search")
	eq(t, cc, "")
	s.Evidence[len(s.Evidence)-1].Raw = strings.ReplaceAll(s.Evidence[len(s.Evidence)-1].Raw, "loc=JP", "loc=US")
	cc, _, _ = m.country(s, "search")
	eq(t, cc, "US")
	eq(t, m.decision(cc), false)
	m.policy.Mode = "preferred"
	eq(t, m.decision(cc), false)
	m.policy.AuthorizedCountries = []string{"US"}
	eq(t, m.decision(cc), true)
	m.policy.Mode = "availability"
	eq(t, m.decision(cc), true)
	m.policy.Spare = &SparePolicy{IdentityDirectory: filepath.Join(t.TempDir(), "unavailable"), Adapter: "/absent", Family: 4, Attempts: 2, CooldownSeconds: 1800, MinStandby: 2}
	if err := m.configureSpare(); err != nil {
		t.Fatal(err)
	}
	samples := f.cycle(t, "test")
	delete(samples, "native6")
	delete(samples, "vps")
	s = samples["warp"]
	s.Identity = "UNKNOWN"
	samples["warp"] = s
	tries := 0
	emit := func(v any) error {
		if _, ok := v.(map[string]any)["maintenance_attempt"]; ok {
			tries++
		}
		return nil
	}
	for i := 0; i < 2; i++ {
		if err := m.maintain(context.Background(), samples, emit); err != nil {
			t.Fatal(err)
		}
	}
	eq(t, tries, 2)
	eq(t, m.state.RetryAfter.After(time.Now()), true)
	eq(t, m.g.active("search"), "native4")
}
