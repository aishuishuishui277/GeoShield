package main

import (
	"encoding/base64"
	bolt "go.etcd.io/bbolt"
	"math/rand"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestMeasuredHistoryGrowth(t *testing.T) {
	for _, limit := range []int{0, 4} {
		c := defaults()
		c.HistoryLimit = &limit
		db := filepath.Join(t.TempDir(), "db")
		rng := rand.New(rand.NewSource(9))
		for i := 1; i <= 64; i++ {
			raw := make([]byte, 16384)
			rng.Read(raw)
			s := Sample{Outlet: "n", Family: 4, IP: "1.1.1.1", Geo: "UNKNOWN", Started: time.Unix(int64(i), 0), Evidence: []Evidence{{Raw: base64.StdEncoding.EncodeToString(raw)}}}
			if e := persist(db, &s, c); e != nil {
				t.Fatal(e)
			}
			if i == 16 || i == 64 {
				info, e := os.Stat(db)
				if e != nil {
					t.Fatal(e)
				}
				t.Logf("limit=%d writes=%d allocated file length=%d bytes", limit, i, info.Size())
			}
		}
		count := 0
		if err := readSamples(db, false, 0, func(Sample) error { count++; return nil }); err != nil {
			t.Fatal(err)
		}
		expect := limit
		if limit == 0 {
			expect = 64
		}
		eq(t, count, expect)
	}
}
func TestExistingDatabaseRequiresExplicitHistoryLimit(t *testing.T) {
	db := filepath.Join(t.TempDir(), "db")
	cfg := defaults()
	save := func(sec int64) {
		s := Sample{Started: time.Unix(sec, 0), Outlet: "n"}
		if err := persist(db, &s, cfg); err != nil {
			t.Fatal(err)
		}
	}
	save(1)
	d, e := bolt.Open(db, 0600, nil)
	if e != nil {
		t.Fatal(e)
	}
	e = d.Update(func(tx *bolt.Tx) error {
		if e := tx.DeleteBucket([]byte("options-v1")); e != nil {
			return e
		}
		return tx.Bucket(rounds).SetSequence(3000)
	})
	if e != nil {
		t.Fatal(e)
	}
	d.Close()
	save(2)
	count := func() int {
		n := 0
		if e := readSamples(db, false, 0, func(Sample) error { n++; return nil }); e != nil {
			t.Fatal(e)
		}
		return n
	}
	eq(t, count(), 2)
	one := 1
	cfg.HistoryLimit = &one
	save(3)
	eq(t, count(), 1)
}
