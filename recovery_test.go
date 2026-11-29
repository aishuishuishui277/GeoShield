package main

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func replayTask(t *testing.T) (*recWorker, Outlet, Sample) {
	t.Helper()
	c := defaults()
	c.Recovery = &RecoveryPolicy{Node: "replay", Target: "JP", IntervalSeconds: 2, StableRounds: 3, StableSeconds: 8}
	w, e := recoveryWorker(c, filepath.Join(t.TempDir(), "tasks.db"))
	if e != nil {
		t.Fatal(e)
	}
	o := Outlet{Name: "native4", Kind: "direct", Role: "native", Source: "127.0.0.1", Interface: "lo", ExpectedIP: "1.1.1.1", Family: 4}
	s := Sample{Outlet: o.Name, Role: o.Role, Kind: o.Kind, Interface: o.Interface, Source: o.Source, Family: 4, IP: o.ExpectedIP, Identity: "VERIFIED"}
	for i, n := range []string{"echo-before", "Chrome Variations country", "YouTube Music region page", "echo-after"} {
		e := Evidence{Name: n, Code: 200, Local: "127.0.0.1:1234", Level: "L1", Status: "OBSERVED"}
		switch i {
		case 0:
			e.Raw = s.IP
		case 1:
			e.Country = "CN"
		case 2:
			e.Status = "REGION_RESTRICTED"
		case 3:
			e.Raw = "ip=" + s.IP + "\nwarp=off\nloc=JP\n"
		}
		s.Evidence = append(s.Evidence, e)
	}
	return w, o, s
}
func TestRecoveryReplayAndReturn(t *testing.T) {
	w, o, s := replayTask(t)
	f, g, p := groupedFixture(t)
	g.runner.c.Outlets[0].Interface = "lo"
	g.outlets[o.Name] = g.runner.c.Outlets[0]
	f.c.Outlets[0].Interface = "lo"
	p.policy.RecoveryGate = w.db + ".gate.json"
	p.policy.RecoveryNode = w.p.Node
	origin := time.Now().UTC().Add(-30 * time.Second)
	var task *recoveryTask
	record := func(sec int) {
		t.Helper()
		s.Started = origin.Add(time.Duration(sec) * time.Second)
		var e error
		task, e = w.ingest(s, o)
		if e != nil {
			t.Fatal(e)
		}
		if e = w.gate(); e != nil {
			t.Fatal(e)
		}
	}
	record(0)
	record(3)
	eq(t, task.Incidents, 1)
	p.publish(p.groups[0], "native6")
	p.policy.RecoverySeconds = 1
	// Ready primary in existing pool, independently held by recovery gate.
	step := func(cut bool) {
		t.Helper()
		if e := p.step(context.Background(), f.cycle(t, "test"), func(v any) error {
			if ev, ok := v.(poolEvent); ok && cut && ev.Action == "trial_started" {
				f.mu.Lock()
				f.business["native4"] = -1
				f.mu.Unlock()
			}
			return nil
		}); e != nil {
			t.Fatal(e)
		}
	}
	step(false)
	step(false)
	s.Evidence[1].Country = "JP"
	record(6)
	eq(t, task.Products[w.p.Products[0]].Good, 1)
	s.Evidence[2].Status = "AVAILABLE"
	s.Evidence[2].Level = "L2"
	record(9)
	eq(t, task.State, "RECOVERING")
	s.Evidence[1].Country = ""
	record(12)
	eq(t, task.Products[w.p.Products[0]].Good, 0)
	eq(t, g.active("search"), "native6")
	s.Evidence[1].Country = "JP"
	record(15)
	record(18)
	time.Sleep(1050 * time.Millisecond)
	step(false)
	eq(t, g.active("search"), "native6")
	record(24)
	eq(t, task.State, "RECOVERED")
	step(true)
	eq(t, g.active("search"), "native6")
	s0, e := g.throughEntry(context.Background(), "search")
	if e != nil {
		t.Fatal(e)
	}
	eq(t, s0.IP, f.ips["native6"])
	f.business["native4"] = 0
	for _, h := range p.state.Health["native4"] {
		h.CooldownUntil = time.Time{}
	}
	step(false)
	eq(t, g.active("search"), "native4")
	eq(t, len(p.state.NativeReturns), 1)
	live, e := g.throughEntry(context.Background(), "search")
	if e != nil {
		t.Fatal(e)
	}
	eq(t, live.IP, f.ips["native4"])
	t.Log("replay: 2 bad rounds, partial product recovery, UNKNOWN reset, stable window, failed private return retained standby, committed native return")
	s.Evidence[2].Status = "REGION_RESTRICTED"
	record(27)
	record(30)
	eq(t, task.Recurrences, 1)
}
func TestRecoveryRestartIdentityAndDraft(t *testing.T) {
	w, o, s := replayTask(t)
	at := time.Now().UTC().Add(-time.Minute)
	s.Started = at
	w.ingest(s, o)
	s.Started = at.Add(3 * time.Second)
	task, e := w.ingest(s, o)
	if e != nil {
		t.Fatal(e)
	}
	eq(t, task.Incidents, 1)
	cfg := filepath.Join(t.TempDir(), "c.json")
	blob, _ := json.Marshal(w.c)
	os.WriteFile(cfg, blob, 0600)
	cli := func(args ...string) error {
		return recoveryCLI(context.Background(), append(args, "--config", cfg, "--db", w.db, "--id", task.ID), io.Discard)
	}
	if cli("prepare", "--out", filepath.Join(cfg, "bad")) == nil {
		t.Fatal("expected draft failure")
	}
	if e = cli("prepare", "--out", filepath.Join(t.TempDir(), "draft")); e != nil {
		t.Fatal(e)
	}
	date := time.Now().UTC().Format("2006-01-02")
	for i := 0; i < 2; i++ {
		if e = cli("submitted", "--date", date); e != nil {
			t.Fatal(e)
		}
	}
	if e = cli("pause"); e != nil {
		t.Fatal(e)
	}
	if e = cli("resume"); e != nil {
		t.Fatal(e)
	}
	fresh, e := recoveryWorker(w.c, w.db)
	if e != nil {
		t.Fatal(e)
	}
	ls, _ := fresh.tasks()
	eq(t, ls[0].Submissions, 1)
	eq(t, ls[0].Submitted, date)
	s.Started = at.Add(6 * time.Second)
	s.Role = "candidate"
	v, e := fresh.ingest(s, o)
	if e != nil || v != nil {
		t.Fatal("alternate influenced native")
	}
	s.Role = "native"
	s.IP = "8.8.8.8"
	o.ExpectedIP = s.IP
	s.Evidence[0].Raw = s.IP
	s.Evidence[3].Raw = "ip=" + s.IP + "\nwarp=off\n"
	v, e = fresh.ingest(s, o)
	if e != nil {
		t.Fatal(e)
	}
	eq(t, v.ID != task.ID, true)
	eq(t, v.Incidents, 0)
}
func TestGeofeedScopeAndFailure(t *testing.T) {
	ref := feedRef{"https://example.com/feed", "registry", "1.1.1.0", "1.1.1.255"}
	p, c, e := feedRow("1.0.0.0/8,US\n1.1.1.0/24,JP,,,\n1.1.1.128/25,AU\n", "1.1.1.200", ref)
	if e != nil {
		t.Fatal(e)
	}
	eq(t, p, "1.1.1.128/25")
	eq(t, c, "AU")
	_, c, e = feedRow("1.1.1.0/24,JP\n1.1.1.0/24,CN\n", "1.1.1.1", ref)
	if e == nil || c != "" {
		t.Fatal("ambiguous feed accepted")
	}
	_, c, _ = feedRow("1.0.0.0/8,US\n", "1.1.1.1", ref)
	eq(t, c, "")
	w, o, _ := replayTask(t)
	w.routeFor = func(o Outlet) route {
		return route{out: o, timeout: time.Millisecond, lookup: func(context.Context, string, string) ([]netip.Addr, error) {
			return nil, fmt.Errorf("controlled DNS failure")
		}}
	}
	a := w.authority(context.Background(), o, "1.1.1.1")
	if a.FeedCountry != "" || !strings.Contains(a.Result, "no published") {
		t.Fatal(a.Result)
	}
}
