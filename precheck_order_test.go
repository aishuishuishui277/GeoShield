package main

import "testing"

func TestPrecheckWithCandidateListedFirst(t *testing.T) {
	f := setup(t)
	f.c.Probes = f.c.Probes[1:]
	f.countries["native4"] = "China"
	outlets := f.c.Outlets
	f.c.Outlets = []Outlet{outlets[2], outlets[0], outlets[3], outlets[1]}
	eq(t, len(f.cycle(t, "monitor")), 2)
	s := f.cycle(t, "monitor")
	for _, name := range []string{"warp", "vps"} {
		eq(t, len(s[name].PrecheckTriggers), 1)
		eq(t, s[name].PrecheckTriggers[0], PrecheckTrigger{Outlet: "native4", Reason: "persistent_suspected"})
	}
}
