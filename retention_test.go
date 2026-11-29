package main

import (
	"fmt"
	bolt "go.etcd.io/bbolt"
	"path/filepath"
	"testing"
	"time"
)

func TestRetentionKeepsCurrentAndDropsOldStates(t *testing.T) {
	db := filepath.Join(t.TempDir(), "db")
	c := defaults()
	n := 3
	c.HistoryLimit = &n
	for i := 0; i < 25; i++ {
		name := "n4"
		if i == 0 {
			name = "n6"
		}
		s := Sample{Outlet: name, Family: 4, IP: fmt.Sprint(i), Geo: "MATCH", Started: time.Unix(int64(i+1), 0)}
		if e := persist(db, &s, c); e != nil {
			t.Fatal(e)
		}
	}
	var all, latest []string
	err := readSamples(db, false, 0, func(s Sample) error { all = append(all, s.IP); return nil })
	if err != nil {
		t.Fatal(err)
	}
	err = readSamples(db, true, 0, func(s Sample) error { latest = append(latest, s.IP); return nil })
	if err != nil {
		t.Fatal(err)
	}
	eq(t, all, []string{"24", "23", "22", "0"})
	eq(t, latest, []string{"24", "0"})
	d, e := bolt.Open(db, 0600, &bolt.Options{ReadOnly: true})
	if e != nil {
		t.Fatal(e)
	}
	defer d.Close()
	if e = d.View(func(tx *bolt.Tx) error { eq(t, tx.Bucket(timelines).Stats().KeyN, 4); return nil }); e != nil {
		t.Fatal(e)
	}
}
func TestHistoryPagesExactOnce(t *testing.T) {
	db := filepath.Join(t.TempDir(), "db")
	c := defaults()
	for i := 0; i < 23; i++ {
		s := Sample{Outlet: "n", Started: time.Unix(int64(i+1), 0), IP: fmt.Sprint(i)}
		if e := persist(db, &s, c); e != nil {
			t.Fatal(e)
		}
	}
	n := 22
	if e := readSamples(db, false, 0, func(s Sample) error { eq(t, s.IP, fmt.Sprint(n)); n--; return nil }); e != nil {
		t.Fatal(e)
	}
	eq(t, n, -1)
}
func TestUnrelatedUnknownIsNotBusinessFailure(t *testing.T) {
	f := setup(t)
	f.c.Probes = f.c.Probes[len(f.c.Probes)-1:]
	for i := 0; i < 3; i++ {
		eq(t, len(f.cycle(t, "monitor")), 2)
	}
}
