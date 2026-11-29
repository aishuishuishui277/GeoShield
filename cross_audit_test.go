package main

import (
	"path/filepath"
	"testing"
	"time"
)

func TestReturningToPriorIPReconfirms(t *testing.T) {
	c := defaults()
	db := filepath.Join(t.TempDir(), "db")
	save := func(tick int64, ip, geo string) Sample {
		s := Sample{Started: time.Unix(tick, 0), IP: ip, Outlet: "n", Family: 4, Geo: geo, Reason: "CN"}
		if e := persist(db, &s, c); e != nil {
			t.Fatal(e)
		}
		return s
	}
	save(1, "A", "DISAGREE")
	eq(t, save(2, "A", "DISAGREE").Geo, "GEO_MISMATCH")
	save(3, "B", "MATCH")
	s := save(4, "A", "DISAGREE")
	eq(t, s.Geo, "SUSPECTED")
	if !s.Timeline.Active {
		t.Fatal("lost historical open incident")
	}
	eq(t, save(5, "A", "DISAGREE").Geo, "GEO_MISMATCH")
}
func TestAuxiliaryFailureDoesNotTriggerBusinessFallback(t *testing.T) {
	f := setup(t)
	f.c.Probes = []Probe{{Name: "auxiliary echo", URL: f.c.Probes[2].URL, Kind: "echo"}}
	f.mu.Lock()
	f.business["native4"] = 503
	f.mu.Unlock()
	eq(t, len(f.cycle(t, "monitor")), 2)
	eq(t, len(f.cycle(t, "monitor")), 2)
}
