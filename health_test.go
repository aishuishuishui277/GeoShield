package main

import (
	"context"
	"testing"
	"time"
)

func TestTierDefaultsAndClientCoalescing(t *testing.T) {
	_, g, _ := groupedFixture(t)
	p := &HealthPolicy{}
	if err := p.validate(); err != nil {
		t.Fatal(err)
	}
	if *p != (HealthPolicy{30, 90, 300, 900, 30}) {
		t.Fatal(p)
	}
	g.runner.c.Sandbox.Health = p
	g.badClients = map[string]clientFailures{}
	g.clientWake = make(chan string, 1)
	op := "search"
	name := g.active(op)
	g.clientResult(op, name, true)
	if len(g.clientWake) != 0 {
		t.Fatal("one error caused recheck")
	}
	g.clientResult(op, name, false)
	g.clientResult(op, "unselected", true)
	g.clientResult(op, name, true)
	if len(g.clientWake) != 0 {
		t.Fatal("success or old path was counted")
	}
	for i := 0; i < 20; i++ {
		g.clientResult(op, name, true)
	}
	if len(g.clientWake) != 1 {
		t.Fatal("unexpected wake count")
	}
	if got := <-g.clientWake; got != name {
		t.Fatal(got)
	}
}
func TestTierIsolationAndUnknown(t *testing.T) {
	f, g, _ := groupedFixture(t)
	p := &HealthPolicy{}
	p.validate()
	g.runner.c.Sandbox.Health = p
	s := newHealthLoop(*p)
	s.nextBasic = time.Now()
	s.nextBusiness = time.Now()
	g.clientPaths = map[string]verifiedPath{}
	before := g.active("search")
	var tiers []healthEvent
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	_, err := s.next(ctx, g, func(e healthEvent) error {
		tiers = append(tiers, e)
		if len(tiers) == 2 {
			cancel()
		}
		return nil
	})
	if err == nil || len(tiers) != 2 || tiers[0].Requests != 1 || tiers[1].Requests > 2 || tiers[0].Outlet != before || g.active("search") != before {
		t.Fatal(tiers, err)
	}
	r := g.runner.routeFor
	g.runner.routeFor = func(o Outlet) route { x := r(o); return x }
	g.probes["unauthed"] = Probe{Name: "unauthed", Kind: "landing", URL: "https://unused.invalid/", SecretEnv: "GEOSHIELD_NOT_CONFIGURED_TEST"}
	if result, count := g.quick(context.Background(), before, []string{"unauthed"}, false); result != "UNKNOWN" || count != 1 {
		t.Fatal(result, count)
	}
	_ = f
}
