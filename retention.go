package main

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"fmt"
	bolt "go.etcd.io/bbolt"
)

// Keep the most recent sequence window plus a current sample per outlet.
// Existing databases retain their original policy unless explicitly configured.
func trimHistory(samples, states, latest *bolt.Bucket, id uint64, limit int) error {
	if limit <= 0 || id <= uint64(limit) {
		return nil
	}
	cutoff := id - uint64(limit)
	current := map[string]bool{}
	currentState := map[string]bool{}
	if err := latest.ForEach(func(_, v []byte) error {
		var p lastSample
		if err := json.Unmarshal(v, &p); err != nil {
			return err
		}
		current[string(p.Row)] = true
		currentState[string(p.Key)] = true
		return nil
	}); err != nil {
		return err
	}
	var remove [][]byte
	cur := samples.Cursor()
	for k, _ := cur.First(); k != nil && binary.BigEndian.Uint64(k) <= cutoff; k, _ = cur.Next() {
		if !current[string(k)] {
			remove = append(remove, bytes.Clone(k))
		}
		if len(remove) == 32 {
			break
		}
	}
	for _, k := range remove {
		var s Sample
		if err := decodeSample(samples.Get(k), &s); err != nil {
			return err
		}
		key, _ := json.Marshal([]string{s.Outlet, fmt.Sprint(s.Family), s.Policy, s.IP})
		if raw := states.Get(key); raw != nil && !currentState[string(key)] {
			var state Incident
			if err := json.Unmarshal(raw, &state); err != nil {
				return err
			}
			if state.LastObservation.Equal(s.Started) {
				if err := states.Delete(key); err != nil {
					return err
				}
			}
		}
		if err := samples.Delete(k); err != nil {
			return err
		}
	}
	return nil
}
