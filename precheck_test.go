package main

import "testing"

func TestPersistentSuspicionPrechecksWithoutConfirming(t *testing.T) {
	f := setup(t)
	f.c.Probes = f.c.Probes[1:]
	f.countries["native4"] = "China"
	eq(t, len(f.cycle(t, "monitor")), 2)
	second := f.cycle(t, "monitor")
	eq(t, len(second), 4)
	eq(t, second["native4"].Geo, "SUSPECTED")
	eq(t, second["native4"].Timeline.Active, false)
	eq(t, len(f.cycle(t, "monitor")), 2)
}
