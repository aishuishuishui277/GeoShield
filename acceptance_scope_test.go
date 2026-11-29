package main

import (
	"context"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestIndependentProcessWriterDuringReport(t *testing.T) {
	cfg := defaults()
	db := os.Getenv("GEOSHIELD_CHILD_WRITES_DB")
	if db != "" {
		s := Sample{Started: time.Now(), Outlet: "child", Geo: "UNKNOWN"}
		if err := persist(db, &s, cfg); err != nil {
			t.Fatal(err)
		}
		return
	}
	db = filepath.Join(t.TempDir(), "db")
	s := Sample{Started: time.Now(), Outlet: "parent", Geo: "UNKNOWN"}
	if e := persist(db, &s, cfg); e != nil {
		t.Fatal(e)
	}
	err := readSamples(db, false, 1, func(Sample) error {
		ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
		defer cancel()
		cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestIndependentProcessWriterDuringReport$")
		cmd.Env = append(os.Environ(), "GEOSHIELD_CHILD_WRITES_DB="+db)
		raw, e := cmd.CombinedOutput()
		if e != nil {
			t.Log(string(raw))
		}
		return e
	})
	if err != nil {
		t.Fatal(err)
	}
}
func TestDifferentPolicyDoesNotInheritStreak(t *testing.T) {
	f := setup(t)
	f.c.Outlets[0].Country = ""
	f.mu.Lock()
	f.business["native4"] = 503
	f.mu.Unlock()
	eq(t, len(f.cycle(t, "monitor")), 2)
	f.c.Probes[2].Contains = "new criterion"
	eq(t, len(f.cycle(t, "monitor")), 2)
	eq(t, len(f.cycle(t, "monitor")), 4)
}
func TestMissingTargetAttributionIsExplicit(t *testing.T) {
	f := setup(t)
	s := f.cycle(t, "test")["vps"]
	eq(t, evidence(t, s, "business").PathEvidence, "operation observed; target source IP unverified")
	if !strings.Contains(s.RecommendationNote, "per probe") {
		t.Fatal(s.RecommendationNote)
	}
	f.c.Probes[2].ClientIPPath = "absent"
	s = f.cycle(t, "test")["vps"]
	eq(t, evidence(t, s, "business").Status, "AVAILABLE")
	eq(t, s.Recommended, []string{"search"})
}
func TestInvalidOutletDiagnosedInIsolation(t *testing.T) {
	f := setup(t)
	f.c.Outlets[0].Family = 5
	b, _ := json.Marshal(f.c)
	p := filepath.Join(t.TempDir(), "cfg")
	if e := os.WriteFile(p, b, 0600); e != nil {
		t.Fatal(e)
	}
	var e error
	f.c, e = configuration(p)
	if e != nil {
		t.Fatal(e)
	}
	z := f.cycle(t, "scan")
	eq(t, z["native4"].Geo, "UNKNOWN")
	eq(t, z["native6"].Geo, "HEALTHY")
}
