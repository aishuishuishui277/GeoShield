package main

import (
	"path/filepath"
	"testing"
	"time"
)

func TestEvictDuplicateKeepsPinnedIncident(t *testing.T) {
	c := defaults()
	n := 1
	c.HistoryLimit = &n
	db := filepath.Join(t.TempDir(), "db")
	save := func(out string, sec int64, geo string) Sample {
		s := Sample{Outlet: out, Family: 4, IP: "1.1.1.1", Started: time.Unix(sec, 0), Geo: geo, Reason: "CN"}
		if e := persist(db, &s, c); e != nil {
			t.Fatal(e)
		}
		return s
	}
	save("A", 1, "DISAGREE")
	save("A", 1, "DISAGREE")
	save("B", 2, "MATCH")
	eq(t, save("A", 3, "DISAGREE").Geo, "GEO_MISMATCH")
}
