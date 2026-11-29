package main

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"slices"

	bolt "go.etcd.io/bbolt"
	"time"
)

type RecoveryPolicy struct {
	DraftDirectory                                                                string
	Node, Target, AuthorityOutlet, PublicRead, SandboxSocket, SandboxOperation    string
	ProviderCountry, ProviderReference                                            string
	Products, Experiments                                                         []string
	IntervalSeconds, ConfirmRounds, StableRounds, StableSeconds, AuthoritySeconds int
	Maintenance                                                                   *MaintenancePolicy `json:",omitempty"`
}
type productTrack struct {
	PendingRestriction                         bool
	Status, Raw, Hash, Level                   string
	Bad, Good                                  int
	Required, Stable                           bool
	FirstBad, LastNormal, GoodSince, Confirmed time.Time
}
type activity struct {
	Count, Bytes, Millis int64
	First, Last          time.Time
	Result               string
}
type recoveryTask struct {
	Replacement                                                                      bool
	BaselineGood                                                                     int
	BaselineSince, EpisodeFirstBad                                                   time.Time
	PreparedKinds                                                                    map[string]bool
	LastIdentityFailure                                                              time.Time
	ID, Node, IP, Outlet, Interface, Source, Target, State, Prepared, Submitted      string
	ObservedMillis                                                                   int64
	Family, Incidents, Recurrences, Reports, Submissions                             int
	FirstBad, LastNormal, LastSeen, Signs, Recovered, LastAuthority, LastMaintenance time.Time
	Products                                                                         map[string]*productTrack
	Experiments                                                                      map[string]*activity
	PausedExperiments                                                                map[string]bool
	Authority                                                                        feedReport
}
type recEvent struct {
	At           time.Time
	Kind, Detail string
	Sample       *Sample `json:",omitempty"`
}
type recWorker struct {
	c        Config
	p        RecoveryPolicy
	db       string
	routeFor func(Outlet) route
}

func recoveryWorker(c Config, db string) (*recWorker, error) {
	if c.Recovery == nil {
		return nil, errors.New("Recovery configuration required")
	}
	p := *c.Recovery
	if p.Node == "" || !validCC(p.Target) {
		return nil, errors.New("set Recovery.Node and two-letter Target")
	}
	if p.IntervalSeconds == 0 {
		p.IntervalSeconds = 21600
	}
	if p.ConfirmRounds == 0 {
		p.ConfirmRounds = 2
	}
	if p.StableRounds == 0 {
		p.StableRounds = 3
	}
	if p.StableSeconds == 0 {
		p.StableSeconds = 86400
	}
	if p.AuthoritySeconds == 0 {
		p.AuthoritySeconds = 86400
	}
	if p.IntervalSeconds < 1 || p.ConfirmRounds < 2 || p.StableRounds < 2 || p.StableSeconds < 1 || p.AuthoritySeconds < 1 {
		return nil, errors.New("invalid recovery timing")
	}
	if len(p.Products) == 0 {
		p.Products = []string{"Chrome Variations country", "YouTube Music region page"}
	}
	for _, name := range p.Products {
		ok := false
		for _, v := range c.Probes {
			if v.Name == name && !v.Fixture {
				ok = true
			}
		}
		if !ok {
			return nil, fmt.Errorf("missing live recovery probe %q", name)
		}
	}
	for _, name := range p.Experiments {
		if !slices.Contains([]string{"A", "B", "C", "D", "E"}, name) {
			return nil, fmt.Errorf("unknown experiment %q", name)
		}
	}
	if err := validateMaintenancePolicy(p.Maintenance); err != nil {
		return nil, err
	}
	w := &recWorker{c: c, p: p, db: db, routeFor: func(o Outlet) route { return route{out: o, timeout: c.timeout()} }}
	return w, nil
}
func idFor(node, ip, target string) string {
	return fmt.Sprintf("%x", sha256.Sum256([]byte(node+"\x00"+ip+"\x00"+target)))[:24]
}
func recTx(path string, write bool, fn func(*bolt.Tx) error) error {
	if write {
		if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
			return err
		}
	}
	db, err := bolt.Open(path, 0600, &bolt.Options{ReadOnly: !write, Timeout: 2 * time.Second})
	if err != nil {
		return err
	}
	defer db.Close()
	if write {
		return db.Update(fn)
	}
	return db.View(fn)
}

var taskBucket = []byte("native-recovery-v1")

func getTask(b *bolt.Bucket, id string) (*recoveryTask, error) {
	if b == nil || b.Get([]byte(id)) == nil {
		return nil, nil
	}
	var t recoveryTask
	err := json.Unmarshal(b.Get([]byte(id)), &t)
	return &t, err
}
func putTask(b *bolt.Bucket, t *recoveryTask) error {
	raw, err := json.Marshal(t)
	if err != nil {
		return err
	}
	return b.Put([]byte(t.ID), raw)
}
func recLog(tx *bolt.Tx, id string, e recEvent, limit int) error {
	root, err := tx.CreateBucketIfNotExists([]byte("recovery-history-v1"))
	if err != nil {
		return err
	}
	b, err := root.CreateBucketIfNotExists([]byte(id))
	if err != nil {
		return err
	}
	seq, err := b.NextSequence()
	if err != nil {
		return err
	}
	raw, err := json.Marshal(e)
	if err != nil {
		return err
	}
	if err = b.Put(binary.BigEndian.AppendUint64(nil, seq), raw); err != nil {
		return err
	}
	if limit > 0 && seq > uint64(limit) {
		return b.Delete(binary.BigEndian.AppendUint64(nil, seq-uint64(limit)))
	}
	return nil
}
func (w *recWorker) limit() int {
	if w.c.HistoryLimit != nil {
		return *w.c.HistoryLimit
	}
	return 128
}
func listTasks(tx *bolt.Tx) (out []recoveryTask, err error) {
	b := tx.Bucket(taskBucket)
	if b == nil {
		return
	}
	err = b.ForEach(func(k, v []byte) error {
		var t recoveryTask
		if e := json.Unmarshal(v, &t); e != nil {
			return e
		}
		out = append(out, t)
		return nil
	})
	return
}
func nativeOutlet(o Outlet) bool {
	return !o.Disabled && o.Role == "native" && o.Kind == "direct" && o.Proxy == "" && o.ProxyEnv == "" && o.Interface != "" && o.Source != ""
}
func bound(s Sample, o Outlet) bool {
	if !nativeOutlet(o) || s.Role != o.Role || s.Kind != o.Kind || s.Outlet != o.Name || s.Interface != o.Interface || len(s.Evidence) < 2 || s.Family != o.Family {
		return false
	}
	first, last := s.Evidence[0], s.Evidence[len(s.Evidence)-1]
	a, ok := echoIP(first)
	b, ok2 := echoIP(last)
	if !ok || !ok2 || a != b || a.String() != s.IP || family(a) != o.Family || traceField(last.Raw, "warp") != "off" || s.Identity == "MISMATCH" {
		return false
	}
	if s.Identity != "VERIFIED" && !(s.Identity == "OBSERVED" && a.String() == o.Source) {
		return false
	}
	for _, v := range []Evidence{first, last} {
		host, _, err := net.SplitHostPort(v.Local)
		if err != nil || !sameAddr(host, o.Source) {
			return false
		}
	}
	return true
}
func sameAddr(a, b string) bool {
	x, e := netip.ParseAddr(a)
	y, f := netip.ParseAddr(b)
	return e == nil && f == nil && x.Unmap() == y.Unmap()
}
func (w *recWorker) classify(s Sample, o Outlet, name string) (string, Evidence) {
	e := operationEvidence(s, name)
	host, _, err := net.SplitHostPort(e.Local)
	if (e.TargetIP != "" && !sameAddr(e.TargetIP, s.IP)) || err != nil || !sameAddr(host, o.Source) || e.Fixture || e.PathEvidence == "target IP differs from echo" || e.PathEvidence == "target IP field missing or invalid" {
		return "UNKNOWN", e
	}
	for _, p := range w.c.Probes {
		if p.Name != name {
			continue
		}
		if e.Status == "REGION_RESTRICTED" {
			return "BAD", e
		}
		if p.Kind == "variations-country" && e.Status == "OBSERVED" && validCC(e.Country) {
			if e.Country == w.p.Target {
				return "GOOD", e
			}
			return "BAD", e
		}
		if e.Status == "AVAILABLE" && (e.Level == "L2" || e.Level == "L3") {
			return "GOOD", e
		}
	}
	return "UNKNOWN", e
}
func invalidate(t *recoveryTask) {
	t.BaselineGood = 0
	t.BaselineSince = time.Time{}
	for _, v := range t.Products {
		v.Bad = 0
		v.Good = 0
		v.GoodSince = time.Time{}
		v.Stable = false
	}
	if t.State == "RECOVERING" {
		t.State = "MAINTAINING"
	}
}
func (w *recWorker) apply(t *recoveryTask, s Sample, o Outlet) {
	at := s.Started
	prev := t.State
	if !t.LastSeen.IsZero() && at.Sub(t.LastSeen) > time.Duration(2*w.p.IntervalSeconds+w.c.TimeoutSeconds*(len(w.p.Products)+3))*time.Second {
		invalidate(t)
	}
	if t.Incidents > 0 && !t.LastSeen.IsZero() && at.Sub(t.LastSeen) <= time.Duration(2*w.p.IntervalSeconds+w.c.TimeoutSeconds*(len(w.p.Products)+3))*time.Second && t.State != "RECOVERED" {
		t.ObservedMillis += at.Sub(t.LastSeen).Milliseconds()
	}
	t.LastSeen = at
	if !bound(s, o) || s.IP != t.IP {
		invalidate(t)
		return
	}
	grew := false
	allGood := true
	for _, name := range w.p.Products {
		status, e := w.classify(s, o, name)
		v := t.Products[name]
		if v == nil {
			v = &productTrack{}
			t.Products[name] = v
		}
		v.Status = status
		v.Level = e.Level
		v.Hash = e.SHA256
		v.Raw = e.Detail
		if e.Country != "" {
			v.Raw = e.Country
		}
		switch status {
		case "BAD":
			v.PendingRestriction = true
			if v.Bad == 0 {
				v.FirstBad = at
			}
			v.Bad++
			v.Good = 0
			v.GoodSince = time.Time{}
			v.Stable = false
			if v.Bad >= w.p.ConfirmRounds {
				v.Required = true
				grew = true
			}
		case "GOOD":
			v.PendingRestriction = false
			v.Bad = 0
			v.LastNormal = at
			if v.Required {
				if v.Good == 0 {
					v.GoodSince = at
				}
				v.Good++
				if v.Good >= w.p.StableRounds && at.Sub(v.GoodSince) >= time.Duration(w.p.StableSeconds)*time.Second {
					if !v.Stable {
						v.Confirmed = at
					}
					v.Stable = true
				}
			}
		default:
			v.Bad = 0
			v.Good = 0
			v.GoodSince = time.Time{}
			v.Stable = false
		}
		if status != "GOOD" {
			allGood = false
		}
	}
	if allGood {
		if t.BaselineGood == 0 {
			t.BaselineSince = at
		}
		t.BaselineGood++
		t.LastNormal = at
	} else {
		t.BaselineGood = 0
		t.BaselineSince = time.Time{}
	}
	if grew && (t.Incidents == 0 || prev == "RECOVERED") {
		if prev == "RECOVERED" {
			t.Recurrences++
		}
		t.EpisodeFirstBad = at
		for _, v := range t.Products {
			if v.Bad >= w.p.ConfirmRounds && v.FirstBad.Before(t.EpisodeFirstBad) {
				t.EpisodeFirstBad = v.FirstBad
			}
		}
		t.Incidents++
		t.State = "MAINTAINING"
		t.Signs = time.Time{}
		t.Recovered = time.Time{}
		if t.FirstBad.IsZero() {
			t.FirstBad = at
			for _, v := range t.Products {
				if v.Required && v.FirstBad.Before(t.FirstBad) {
					t.FirstBad = v.FirstBad
				}
			}
		}
	}
	if t.Incidents == 0 {
		return
	}
	stable, signs, bad := true, false, false
	for _, v := range t.Products {
		if v.Required {
			if !v.Stable || v.Status != "GOOD" {
				stable = false
			}
			if v.Good > 0 {
				signs = true
			}
			if v.Status == "BAD" {
				bad = true
			}
		}
	}
	if prev == "RECOVERED" && !grew {
		return
	}
	switch {
	case stable:
		t.State = "RECOVERED"
		if t.Recovered.IsZero() {
			t.Recovered = at
		}
	case signs && !bad:
		t.State = "RECOVERING"
		if t.Signs.IsZero() {
			t.Signs = at
		}
	case t.Submitted != "":
		t.State = "CORRECTION_SUBMITTED"
	case t.Prepared != "":
		t.State = "CORRECTION_PREPARED"
	default:
		t.State = "MAINTAINING"
	}
}

func (w *recWorker) ingest(s Sample, o Outlet) (t *recoveryTask, err error) {
	err = recTx(w.db, true, func(tx *bolt.Tx) error {
		b, err := tx.CreateBucketIfNotExists(taskBucket)
		if err != nil {
			return err
		}
		// On lost identity or address replacement, break the old observation streak.
		replacement := false
		var changes []recoveryTask
		err = b.ForEach(func(_, v []byte) error {
			var old recoveryTask
			if e := json.Unmarshal(v, &old); e != nil {
				return e
			}
			if old.Node == w.p.Node && old.Target == w.p.Target && old.Outlet == o.Name && old.Family == o.Family && old.IP != s.IP && old.Incidents > 0 {
				replacement = true
			}
			if old.Node == w.p.Node && old.Outlet == o.Name && old.Family == o.Family && old.Target == w.p.Target && old.State != "PAUSED" && (!bound(s, o) || old.IP != s.IP) && s.Started.After(old.LastSeen) && s.Started.After(old.LastIdentityFailure) {
				invalidate(&old)
				old.LastIdentityFailure = s.Started
				changes = append(changes, old)
			}
			return nil
		})
		if err != nil {
			return err
		}
		for i := range changes {
			if err = putTask(b, &changes[i]); err != nil {
				return err
			}
		}
		if !bound(s, o) {
			return nil
		}
		id := idFor(w.p.Node, s.IP, w.p.Target)
		t, err = getTask(b, id)
		if err != nil {
			return err
		}
		if t == nil {
			t = &recoveryTask{Replacement: replacement, ID: id, Node: w.p.Node, IP: s.IP, Family: s.Family, Target: w.p.Target, Outlet: o.Name, Interface: o.Interface, Source: o.Source, State: "PENDING", Products: map[string]*productTrack{}, Experiments: map[string]*activity{}, PausedExperiments: map[string]bool{}}
		}
		if !s.Started.After(t.LastIdentityFailure) || !s.Started.After(t.LastSeen) || (!t.LastSeen.IsZero() && s.Started.Sub(t.LastSeen) < time.Duration(w.p.IntervalSeconds)*time.Second) || t.State == "PAUSED" {
			return nil
		}
		if t.Outlet != o.Name || t.Source != o.Source || t.Interface != o.Interface {
			invalidate(t)
			t.Outlet = o.Name
			t.Source = o.Source
			t.Interface = o.Interface
		}
		w.apply(t, s, o)
		if err = putTask(b, t); err != nil {
			return err
		}
		return recLog(tx, id, recEvent{s.Started, "native_observation", t.State, &s}, w.limit())
	})
	return
}
func (w *recWorker) change(id, kind string, fn func(*recoveryTask) (string, error)) error {
	return recTx(w.db, true, func(tx *bolt.Tx) error {
		b := tx.Bucket(taskBucket)
		t, e := getTask(b, id)
		if e != nil {
			return e
		}
		if t == nil {
			return errors.New("unknown recovery task")
		}
		detail, e := fn(t)
		if e != nil {
			return e
		}
		if detail == "" {
			return nil
		}
		if e = putTask(b, t); e != nil {
			return e
		}
		return recLog(tx, id, recEvent{time.Now().UTC(), kind, detail, nil}, w.limit())
	})
}
func (w *recWorker) activity(id, exp, result string, bytes, ms int64) error {
	return w.change(id, "experiment_"+exp, func(t *recoveryTask) (string, error) {
		if t.State == "PAUSED" || t.PausedExperiments[exp] {
			return "", nil
		}
		at := time.Now().UTC()
		v := t.Experiments[exp]
		if v == nil {
			v = &activity{First: at}
			t.Experiments[exp] = v
		}
		v.Last = at
		v.Count++
		v.Bytes += bytes
		v.Millis += ms
		v.Result = result
		if exp != "A" {
			t.LastMaintenance = at
		}
		return result, nil
	})
}
