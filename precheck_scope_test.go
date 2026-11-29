package main

import (
	"testing"
	"time"
)

func TestSuspicionWindow(t *testing.T) {
	c := defaults()
	c.SuspectIntervalSeconds = 10
	start := time.Now()
	var prev Incident
	for _, step := range []struct {
		sec           int
		geo, identity string
		want          bool
	}{
		{0, "SUSPECTED", "VERIFIED", false}, {1, "UNKNOWN", "VERIFIED", false},
		{2, "SUSPECTED", "VERIFIED", false}, {3, "SUSPECTED", "OBSERVED", false},
		{4, "SUSPECTED", "VERIFIED", false}, {5, "SUSPECTED", "VERIFIED", true},
		{14, "SUSPECTED", "VERIFIED", false}, {15, "SUSPECTED", "VERIFIED", true},
		{16, "MATCH", "VERIFIED", false}, {17, "SUSPECTED", "VERIFIED", false},
	} {
		s := Sample{Role: "native", Outlet: "n", Geo: step.geo, Identity: step.identity, Started: start.Add(time.Duration(step.sec) * time.Second), monitorCandidates: true}
		transition(&s, prev, c)
		eq(t, len(s.PrecheckTriggers) > 0, step.want)
		eq(t, s.Timeline.Active, false)
		prev = s.Timeline
	}
}

func TestCandidateOperationEvidence(t *testing.T) {
	f := setup(t)
	f.c.Probes = append(f.c.Probes, Probe{Name: "target trace", Kind: "trace", URL: f.c.EchoAfter}, Probe{Name: "local fixture", Kind: "custom", URL: f.c.Probes[2].URL, SuccessPath: "answer.text", Fixture: true})
	s := f.cycle(t, "test")["vps"]
	eq(t, s.Recommended, []string{"search", "business", "target trace"})
	eq(t, s.SourceVerifiedRecommended, []string{"target trace"})
	eq(t, evidence(t, s, "business").Level, "L2")
	eq(t, evidence(t, s, "target trace").Level, "L3")
	eq(t, evidence(t, s, "local fixture").Fixture, true)
	eq(t, s.PrecheckTriggers[0].Reason, "manual_test")
}

func TestBusinessTriggerWithUnknownGeoAndFailedFirstCandidate(t *testing.T) {
	f := setup(t)
	f.c.Outlets[0].Country = ""
	f.business["native4"] = 503
	f.c.Outlets[2].Interface = "gs-missing-test"
	eq(t, len(f.cycle(t, "monitor")), 2)
	s := f.cycle(t, "monitor")
	eq(t, s["native4"].Geo, "UNKNOWN")
	eq(t, s["native4"].PrecheckTriggers[0].Reason, "persistent_business_failure")
	eq(t, s["warp"].Identity, "UNKNOWN")
	eq(t, s["vps"].PrecheckTriggers[0].Operation, "business")
	eq(t, evidence(t, s["vps"], "business").Status, "AVAILABLE")
}
