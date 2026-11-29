package main

import "testing"

func TestFieldTraceAttribution(t *testing.T) {
	f := setup(t)
	f.c.Probes = append(f.c.Probes, Probe{Name: "trace transaction", Kind: "trace", URL: f.c.EchoAfter})
	for name, sample := range f.cycle(t, "test") {
		trace := evidence(t, sample, "trace transaction")
		eq(t, trace.Status, "AVAILABLE")
		eq(t, trace.TargetIP, f.ips[name])
		eq(t, trace.PathEvidence, "target IP matches echo")
		eq(t, evidence(t, sample, "business").PathEvidence, "operation observed; target source IP unverified")
	}
}

func TestTraceRequiresValidTransactionForAttribution(t *testing.T) {
	for _, raw := range []string{"ip=10.0.0.1\ncolo=NRT\nh=localhost", "ip=1.1.1.1\nh=localhost", "ip=garbled\ncolo=NRT\nh=localhost"} {
		ev := Evidence{Code: 200, Raw: raw, Status: "UNKNOWN"}
		classify(&ev, Probe{Kind: "trace"})
		eq(t, ev.TargetIP, "")
		eq(t, ev.Status, "UNKNOWN")
	}
}
