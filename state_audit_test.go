package main

import (
	"path/filepath"
	"testing"
	"time"
)

func TestSlowReportAllowsMonitorWrite(t *testing.T) {
	c := defaults()
	db := filepath.Join(t.TempDir(), "db")
	s := Sample{Outlet: "a", Started: time.Now(), Geo: "UNKNOWN"}
	if e := persist(db, &s, c); e != nil {
		t.Fatal(e)
	}
	entered := make(chan struct{})
	release := make(chan struct{})
	done := make(chan error, 1)
	go func() {
		done <- readSamples(db, false, 1, func(Sample) error { close(entered); <-release; return nil })
	}()
	<-entered
	s.Started = time.Now()
	err := persist(db, &s, c)
	close(release)
	if e := <-done; e != nil {
		t.Fatal(e)
	}
	if err != nil {
		t.Fatal("monitor write failed during output:", err)
	}
}
func TestSharedAndDocumentationEcho(t *testing.T) {
	for _, raw := range []string{"100.64.0.1", "192.0.2.2", "2001:db8::1"} {
		_, ok := echoIP(Evidence{Code: 200, Raw: raw})
		if ok {
			t.Errorf("accepted non-global reflection %s", raw)
		}
	}
}
func TestPartialMatchReason(t *testing.T) {
	f := setup(t)
	f.c.Probes = f.c.Probes[:1]
	s := f.cycle(t, "scan")["native4"]
	eq(t, s.Geo, "UNKNOWN")
	if s.Reason == "" {
		t.Fatal("no reason for single-country evidence")
	}
}
