package main

import (
	"encoding/json"
	"os"
	"testing"
	"time"
)

func TestPendingRestrictionAndAddressReplacementGate(t *testing.T) {
	w, o, s := replayTask(t)
	at := time.Now().UTC().Add(-15 * time.Second)
	allow := func() bool {
		raw, e := os.ReadFile(w.db + ".gate.json")
		if e != nil {
			t.Fatal(e)
		}
		var g gateFile
		json.Unmarshal(raw, &g)
		count := 0
		allowed := false
		for _, v := range g.Records {
			if v.IP == s.IP {
				count++
				allowed = v.Allow
			}
		}
		if count != 1 {
			t.Fatalf("want one record, got %d", count)
		}
		return allowed
	}
	record := func(sec int) {
		s.Started = at.Add(time.Duration(sec) * time.Second)
		if _, e := w.ingest(s, o); e != nil {
			t.Fatal(e)
		}
		if e := w.gate(); e != nil {
			t.Fatal(e)
		}
	}
	record(0)
	if allow() {
		t.Error("first restricted native observation permitted a return")
	}
	s.Evidence[1].Country = ""
	s.Evidence[2].Status = "UNKNOWN"
	record(3)
	if allow() {
		t.Error("unknown cleared return hold")
	}
	s.Evidence[1].Country = "CN"
	s.Evidence[2].Status = "REGION_RESTRICTED"
	record(6)
	record(9)
	s.IP = "8.8.8.8"
	o.ExpectedIP = s.IP
	s.Evidence[0].Raw = s.IP
	s.Evidence[3].Raw = "ip=" + s.IP + "\nwarp=off\n"
	s.Evidence[1].Country = "JP"
	s.Evidence[2].Status = "AVAILABLE"
	s.Evidence[2].Level = "L2"
	record(12)
	tasks, err := w.tasks()
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, task := range tasks {
		if task.IP == s.IP {
			found = task.Replacement && task.BaselineGood == 1 && task.Incidents == 0
		}
	}
	if !found {
		t.Fatal("missing independent replacement state")
	}
	if allow() {
		t.Error("replacement admitted before stable baseline")
	}
	record(15)
	record(18)
	if allow() {
		t.Fatal("stable duration not reached")
	}
	record(21)
	if !allow() {
		t.Fatal("stable replacement remains blocked")
	}
}
func TestRecoveryExplicitDifferentTarget(t *testing.T) {
	w, o, s := replayTask(t)
	e := &s.Evidence[2]
	e.Status = "AVAILABLE"
	e.Level = "L2"
	e.TargetIP = s.IP
	good, _ := w.classify(s, o, "YouTube Music region page")
	if good != "GOOD" {
		t.Fatal("same-target positive control", good)
	}
	e.TargetIP = "8.8.8.8"
	status, _ := w.classify(s, o, "YouTube Music region page")
	if status == "GOOD" {
		t.Error("different observed target address counted as recovery")
	}
}
