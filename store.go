package main

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"fmt"
	bolt "go.etcd.io/bbolt"
	"os"
	"path/filepath"
	"time"
)

var rounds = []byte("samples-v1")
var timelines = []byte("incidents-v1")

func persist(path string, s *Sample, c Config) error {
	if e := os.MkdirAll(filepath.Dir(path), 0700); e != nil {
		return e
	}
	db, e := bolt.Open(path, 0600, &bolt.Options{Timeout: 5 * time.Second})
	if e != nil {
		return e
	}
	defer db.Close()
	return db.Update(func(tx *bolt.Tx) error {
		newStore := tx.Bucket(rounds) == nil
		options, e := tx.CreateBucketIfNotExists([]byte("options-v1"))
		if e != nil {
			return e
		}
		if newStore {
			if e = options.Put([]byte("created-with-retention"), []byte{1}); e != nil {
				return e
			}
		}
		b, e := tx.CreateBucketIfNotExists(rounds)
		if e != nil {
			return e
		}
		states, e := tx.CreateBucketIfNotExists(timelines)
		if e != nil {
			return e
		}
		key, _ := json.Marshal([]string{s.Outlet, fmt.Sprint(s.Family), s.Policy, s.IP})
		var prev Incident
		if raw := states.Get(key); raw != nil {
			if e = json.Unmarshal(raw, &prev); e != nil {
				return e
			}
		}
		last, e := tx.CreateBucketIfNotExists([]byte("latest-v1"))
		if e != nil {
			return e
		}
		var prior lastSample
		if raw := last.Get([]byte(s.Outlet)); raw != nil {
			if e = json.Unmarshal(raw, &prior); e != nil {
				return e
			}
		}
		id, e := b.NextSequence()
		if e != nil {
			return e
		}
		row := binary.BigEndian.AppendUint64(nil, id)
		if s.Started.After(prev.LastObservation) && s.Started.After(prior.Started) {
			s.changes(prior)
			if !bytes.Equal(prior.Key, key) {
				prev.SuspectedStreak = 0
				prev.LastSuspectPrecheck = time.Time{}
				prev.FailureStreak = nil
				prev.Bad = 0
				prev.Good = 0
				prev.RecoverySeen = time.Time{}
			}
			pointer := lastSample{s.Started, key, row, s.IP, s.Metadata.Prefix, s.Metadata.RegisteredCountry, s.Metadata.FeedCountry, s.Metadata.TraceCountry}
			meta, e := json.Marshal(pointer)
			if e != nil {
				return e
			}
			if e = last.Put([]byte(s.Outlet), meta); e != nil {
				return e
			}
			transition(s, prev, c)
			state, e := json.Marshal(s.Timeline)
			if e != nil {
				return e
			}
			if e = states.Put(key, state); e != nil {
				return e
			}
		} else {
			s.Geo = "UNKNOWN"
			s.Reason = "overlapping older observation"
			s.Timeline = prev
		}
		data, e := encodeSample(s)
		if e != nil {
			return e
		}
		if e = b.Put(row, data); e != nil {
			return e
		}
		limit := 0
		if options.Get([]byte("created-with-retention")) != nil {
			limit = 2048
		}
		if c.HistoryLimit != nil {
			limit = *c.HistoryLimit
		}
		return trimHistory(b, states, last, id, limit)
	})
}
func readSamples(path string, latest bool, limit int, visit func(Sample) error) error {
	if _, e := os.Stat(path); os.IsNotExist(e) {
		return nil
	}
	// Snapshot a bounded batch under the shared file lock; slow stdout runs after close.
	var before []byte
	seen := map[string]bool{}
	count := 0
	for {
		var rows [][]byte
		finished := false
		db, err := bolt.Open(path, 0600, &bolt.Options{ReadOnly: true, Timeout: 5 * time.Second})
		if err != nil {
			return err
		}
		err = db.View(func(tx *bolt.Tx) error {
			b := tx.Bucket(rounds)
			if b == nil {
				finished = true
				return nil
			}
			if idx := tx.Bucket([]byte("latest-v1")); latest && idx != nil {
				finished = true
				cur := idx.Cursor()
				for k, v := cur.First(); k != nil && (limit == 0 || limit < 0 || len(rows) < limit); k, v = cur.Next() {
					var p lastSample
					if e := json.Unmarshal(v, &p); e != nil {
						return e
					}
					raw := b.Get(p.Row)
					if raw == nil {
						return fmt.Errorf("latest sample missing for outlet %q", k)
					}
					rows = append(rows, bytes.Clone(raw))
				}
				return nil
			}
			cur := b.Cursor()
			var k, v []byte
			if before == nil {
				k, v = cur.Last()
			} else {
				k, v = cur.Seek(before)
				if k == nil {
					k, v = cur.Last()
				} else {
					k, v = cur.Prev()
				}
			}
			for ; k != nil; k, v = cur.Prev() {
				rows = append(rows, bytes.Clone(v))
				before = bytes.Clone(k)
				if len(rows) >= 8 || (!latest && limit > 0 && count+len(rows) >= limit) {
					return nil
				}
			}
			finished = true
			return nil
		})
		closeErr := db.Close()
		if err != nil {
			return err
		}
		if closeErr != nil {
			return closeErr
		}
		for _, v := range rows {
			var s Sample
			if err := decodeSample(v, &s); err != nil {
				return err
			}
			if latest {
				if seen[s.Outlet] {
					continue
				}
				seen[s.Outlet] = true
			}
			if err := visit(s); err != nil {
				return err
			}
			count++
			if limit > 0 && count >= limit {
				return nil
			}
		}
		if finished {
			return nil
		}
	}
}
