package main

import (
	"fmt"
	"path/filepath"
	"sync"
	"testing"
	"time"
)

func TestUnobservedRoundBreaksConfirmation(t *testing.T) {
	cfg := defaults()
	db := filepath.Join(t.TempDir(), "db")
	now := time.Now()
	save := func(offset int, ip, geo string) Sample {
		s := Sample{Started: now.Add(time.Duration(offset) * time.Minute), Outlet: "native", Family: 4, Policy: "fixed", Geo: geo, IP: ip, Reason: "CN"}
		if e := persist(db, &s, cfg); e != nil {
			t.Fatal(e)
		}
		return s
	}
	eq(t, save(0, "192.0.2.1", "DISAGREE").Geo, "SUSPECTED")
	save(1, "", "NETWORK_ERROR")
	eq(t, save(2, "192.0.2.1", "DISAGREE").Geo, "SUSPECTED")
	eq(t, save(3, "192.0.2.1", "DISAGREE").Geo, "GEO_MISMATCH")
	save(4, "192.0.2.2", "MATCH")
	save(2, "192.0.2.1", "DISAGREE")
	var latest Sample
	if e := readSamples(db, true, 0, func(s Sample) error { latest = s; return nil }); e != nil {
		t.Fatal(e)
	}
	eq(t, latest.IP, "192.0.2.2")
	eq(t, latest.Changes, []string{"public IP: 192.0.2.1 -> 192.0.2.2"})
}
func TestConcurrentCommits(t *testing.T) {
	db := filepath.Join(t.TempDir(), "shared.db")
	c := defaults()
	var wg sync.WaitGroup
	errs := make(chan error, 4)
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			s := Sample{Outlet: fmt.Sprint(i), Started: time.Now(), Geo: "MATCH"}
			errs <- persist(db, &s, c)
		}(i)
	}
	wg.Wait()
	close(errs)
	for e := range errs {
		if e != nil {
			t.Fatal(e)
		}
	}
	n := 0
	if e := readSamples(db, false, 0, func(Sample) error { n++; return nil }); e != nil {
		t.Fatal(e)
	}
	eq(t, n, 4)
}
