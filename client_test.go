package main

import (
	"context"
	"net/netip"
	"os"
	"testing"
	"time"
)

func TestClientVerifiedSelection(t *testing.T) {
	g := &sandboxGateway{selected: map[string]string{"music": "primary"}, clientPaths: map[string]verifiedPath{}, outlets: map[string]Outlet{"backup": {Name: "backup"}}, pool: &poolManager{resource: &spareProcess{out: Outlet{Name: "backup"}}}}
	if _, _, ok := g.acquire("music"); ok {
		t.Fatal("cold start was admitted")
	}
	g.selected["music"] = "backup"
	g.clientPaths["music"] = verifiedPath{"backup", "1.1.1.1", time.Now().Add(time.Minute)}
	o, done, ok := g.acquire("music")
	if !ok || o.Name != "backup" {
		t.Fatal("selected outlet missing")
	}
	g.selected["music"] = "primary"
	if _, _, ok := g.acquire("music"); ok {
		t.Fatal("trial leaked previous proof")
	}
	if g.pool.resource.readers.Load() != 1 {
		t.Fatal("active tunnel reference lost")
	}
	done()
	if g.pool.resource.readers.Load() != 0 {
		t.Fatal("reference still held")
	}
	c := ClientPolicy{Domains: map[string]string{"*.google.com": "search", "a.google.com": "other"}}
	for host, want := range map[string]string{"a.google.com": "other", "a.b.google.com": "search", "google.com.attacker.org": "", "google.com": ""} {
		if c.operation(host) != want {
			t.Fatal(host)
		}
	}
	if validDomain("8.8.8.8") {
		t.Fatal("IP admitted as a name")
	}
	r := route{out: Outlet{Family: 4, Kind: "direct"}}
	if _, e := r.dialIP(context.Background(), netip.MustParseAddr("127.0.0.1"), "443"); e == nil {
		t.Fatal("internal destination")
	}
}
func TestReturnGateAbsentCorruptExpired(t *testing.T) {
	w, o, s := replayTask(t)
	m := poolManager{policy: PoolPolicy{Target: "JP", RecoveryNode: w.p.Node, RecoveryGate: w.db + ".gate.json"}}
	if m.recoveryAllows(s) {
		t.Fatal("missing gate permitted return")
	}
	if err := os.WriteFile(m.policy.RecoveryGate, []byte("{"), 0600); err != nil {
		t.Fatal(err)
	}
	if m.recoveryAllows(s) {
		t.Fatal("invalid gate permitted return")
	}
	s.Evidence[1].Country = "JP"
	s.Evidence[2].Status = "AVAILABLE"
	s.Evidence[2].Level = "L2"
	s.Started = time.Now().Add(-24 * time.Hour)
	if _, e := w.ingest(s, o); e != nil {
		t.Fatal(e)
	}
	if e := w.gate(); e != nil {
		t.Fatal(e)
	}
	if m.recoveryAllows(s) {
		t.Fatal("expired gate permitted return")
	}
}
