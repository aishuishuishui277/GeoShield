package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	bolt "go.etcd.io/bbolt"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"time"
)

type gateRecord struct {
	Node, Outlet, IP, Source, Interface, Target, State string
	Family                                             int
	Checked, Expires                                   time.Time
	Allow                                              bool
}
type gateFile struct {
	Version int
	Records []gateRecord
}

func atomicDoc(path string, data []byte) error {
	f, e := os.CreateTemp(filepath.Dir(path), ".geoshield-*")
	if e != nil {
		return e
	}
	defer os.Remove(f.Name())
	if _, e = f.Write(data); e == nil {
		e = f.Sync()
	}
	ce := f.Close()
	if e != nil {
		return e
	}
	if ce != nil {
		return ce
	}
	return os.Rename(f.Name(), path)
}
func (w *recWorker) gate() error {
	return recTx(w.db, true, func(tx *bolt.Tx) error {
		list, e := listTasks(tx)
		if e != nil {
			return e
		}
		g := gateFile{Version: 1}
		for _, t := range list {
			allow := (t.Incidents == 0 || t.State == "RECOVERED") && t.LastSeen.After(t.LastIdentityFailure) && t.State != "PAUSED"
			for _, p := range t.Products {
				if p.PendingRestriction || (p.Required && (!p.Stable || p.Status != "GOOD" || p.Good < w.p.StableRounds || t.LastSeen.Sub(p.GoodSince) < time.Duration(w.p.StableSeconds)*time.Second)) {
					allow = false
				}
			}
			if t.Replacement && (t.BaselineGood < w.p.StableRounds || t.LastSeen.Sub(t.BaselineSince) < time.Duration(w.p.StableSeconds)*time.Second) {
				allow = false
			}
			g.Records = append(g.Records, gateRecord{t.Node, t.Outlet, t.IP, t.Source, t.Interface, t.Target, t.State, t.Family, t.LastSeen, t.LastSeen.Add(time.Duration(2*w.p.IntervalSeconds+w.c.TimeoutSeconds*(len(w.p.Products)+3)) * time.Second), allow})
		}
		b, e := json.Marshal(g)
		if e != nil {
			return e
		}
		return atomicDoc(w.db+".gate.json", b)
	})
}
func (m *poolManager) recoveryAllows(s Sample) bool {
	path := m.policy.RecoveryGate
	if path == "" {
		return true
	}
	b, e := os.ReadFile(path)
	if e != nil {
		return false
	}
	var g gateFile
	if json.Unmarshal(b, &g) != nil || g.Version != 1 {
		return false
	}
	now := time.Now().UTC()
	for _, v := range g.Records {
		if v.Node == m.policy.RecoveryNode && v.Outlet == s.Outlet && v.Source == s.Source && v.Interface == s.Interface && v.IP == s.IP && v.Family == s.Family && v.Target == m.policy.Target {
			return v.Allow && !v.Checked.After(now) && now.Before(v.Expires)
		}
	}
	return false
}
func (w *recWorker) tasks() ([]recoveryTask, error) {
	var list []recoveryTask
	e := recTx(w.db, false, func(tx *bolt.Tx) error { var e error; list, e = listTasks(tx); return e })
	if os.IsNotExist(e) {
		return nil, nil
	}
	return list, e
}
func (w *recWorker) active(t *recoveryTask, x string) bool {
	return slices.Contains(w.p.Experiments, x) && !t.PausedExperiments[x] && t.State != "PAUSED" && t.State != "RECOVERED"
}
func (w *recWorker) measure(ctx context.Context, o Outlet, products []string) Sample {
	c := w.c
	c.Metadata = false
	c.Probes = nil
	for _, p := range w.c.Probes {
		if slices.Contains(products, p.Name) {
			c.Probes = append(c.Probes, p)
		}
	}
	return observe(ctx, c, o, w.routeFor(o))
}
func (w *recWorker) sandboxSample(ctx context.Context) (Sample, error) {
	var s Sample
	if w.p.SandboxSocket == "" || w.p.SandboxOperation == "" {
		return s, errors.New("sandbox socket/operation unspecified")
	}
	tr := &http.Transport{DialContext: func(c context.Context, _, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(c, "unix", w.p.SandboxSocket)
	}}
	defer tr.CloseIdleConnections()
	req, e := http.NewRequestWithContext(ctx, "POST", "http://sandbox/run?operation="+url.QueryEscape(w.p.SandboxOperation), nil)
	if e != nil {
		return s, e
	}
	res, e := (&http.Client{Transport: tr, Timeout: w.c.timeout() * 4}).Do(req)
	if e != nil {
		return s, e
	}
	defer res.Body.Close()
	if res.StatusCode != 200 {
		return s, fmt.Errorf("sandbox HTTP %d", res.StatusCode)
	}
	e = json.NewDecoder(res.Body).Decode(&s)
	return s, e
}
func (w *recWorker) experiments(ctx context.Context, o Outlet, t *recoveryTask) error {
	if t.Incidents == 0 || t.State == "PAUSED" || t.State == "RECOVERED" {
		return nil
	}
	if w.active(t, "B") {
		found := false
		for _, p := range w.c.Probes {
			if p.Name == w.p.PublicRead && (p.Method == "" || p.Method == "GET") && p.SecretEnv == "" && !p.Fixture {
				found = true
			}
		}
		if found {
			s := w.measure(ctx, o, []string{w.p.PublicRead})
			result := "native identity unverified"
			var bytes int64
			for _, e := range s.Evidence {
				bytes += int64(len(e.Raw))
			}
			if bound(s, o) && s.IP == t.IP {
				ev := operationEvidence(s, w.p.PublicRead)
				result = fmt.Sprintf("%s ip=%s local=%s HTTP=%d status=%s sha256=%s", o.Name, s.IP, ev.Local, ev.Code, ev.Status, ev.SHA256)
			}
			if e := w.activity(t.ID, "B", result, bytes, s.DurationMS); e != nil {
				return e
			}
		}
	}
	if w.active(t, "C") && t.Submitted != "" {
		if e := w.activity(t.ID, "C", "post-submission native observation "+t.LastSeen.Format(time.RFC3339Nano), 0, 0); e != nil {
			return e
		}
	}
	if w.active(t, "E") {
		begin := time.Now()
		s, e := w.sandboxSample(ctx)
		result := "unverified alternate"
		if e != nil {
			result = e.Error()
		} else if s.Role == "candidate" && s.IP != "" && s.IP != t.IP && usable(s, w.p.SandboxOperation) {
			result = fmt.Sprintf("alternate verified outlet=%s ip=%s operation=%s native=%s", s.Outlet, s.IP, w.p.SandboxOperation, t.IP)
		} else {
			result = fmt.Sprintf("observed sandbox outlet=%s ip=%s; alternate not confirmed", s.Outlet, s.IP)
		}
		if e = w.activity(t.ID, "E", result, 0, time.Since(begin).Milliseconds()); e != nil {
			return e
		}
	}
	return nil
}
func (w *recWorker) enrich(ctx context.Context, t recoveryTask, o Outlet, force bool) error {
	if !force && time.Since(t.LastAuthority) < time.Duration(w.p.AuthoritySeconds)*time.Second {
		return nil
	}
	begin := time.Now()
	r := w.authority(ctx, o, t.IP)
	var size int64
	for i := range r.Evidence {
		e := &r.Evidence[i]
		size += int64(len(e.Raw))
		if len(e.Raw) > 2048 {
			e.Raw = e.Raw[:2048]
			e.Truncated = true
		}
	}
	err := w.change(t.ID, "authority", func(cur *recoveryTask) (string, error) {
		if cur.State == "PAUSED" || cur.PausedExperiments["D"] {
			return "", nil
		}
		old := cur.Authority
		cur.Authority = r
		cur.LastAuthority = time.Now().UTC()
		return fmt.Sprintf("prior feed=%s %s %s current=%s %s %s via=%s result=%s", old.FeedPrefix, old.FeedCountry, old.Digest, r.FeedPrefix, r.FeedCountry, r.Digest, r.Via, r.Result), nil
	})
	if err != nil {
		return err
	}
	if w.active(&t, "D") {
		return w.activity(t.ID, "D", r.Result, size, time.Since(begin).Milliseconds())
	}
	return nil
}
func (w *recWorker) round(ctx context.Context) error {
	list, e := w.tasks()
	if e != nil {
		return e
	}
	var maintenance Outlet
	var observed []*recoveryTask
	for _, o := range w.c.Outlets {
		if o.Name == w.p.AuthorityOutlet && !o.Disabled {
			maintenance = o
		}
		if !nativeOutlet(o) {
			continue
		}
		paused := false
		for _, v := range list {
			if v.Node == w.p.Node && v.Outlet == o.Name && v.Target == w.p.Target && v.State == "PAUSED" && (v.IP == o.ExpectedIP || v.IP == o.Source) {
				paused = true
			}
		}
		if paused {
			continue
		}
		s := w.measure(ctx, o, w.p.Products)
		if ctx.Err() != nil {
			return ctx.Err()
		}
		t, e := w.ingest(s, o)
		if e != nil {
			return e
		}
		if t != nil {
			observed = append(observed, t)
			if w.active(t, "A") {
				if e = w.activity(t.ID, "A", "native baseline "+s.Started.Format(time.RFC3339Nano), 0, s.DurationMS); e != nil {
					return e
				}
			}
		}
	}
	if e = w.gate(); e != nil {
		return e
	}
	for _, t := range observed {
		for _, o := range w.c.Outlets {
			if o.Name == t.Outlet {
				if e = w.experiments(ctx, o, t); e != nil {
					return e
				}
			}
		}
		if w.active(t, "D") && maintenance.Name != "" {
			if e = w.enrich(ctx, *t, maintenance, false); e != nil {
				return e
			}
		}
		if w.p.DraftDirectory != "" && t.Incidents > 0 && t.State != "PAUSED" && t.State != "RECOVERED" {
			rows, err := w.tasks()
			if err != nil {
				return err
			}
			for i := range rows {
				if rows[i].ID != t.ID {
					continue
				}
				cur := rows[i]
				for _, kind := range []string{"google", "operator"} {
					if cur.PreparedKinds[kind] || (kind == "operator" && cur.Authority.FeedCountry == cur.Target) {
						continue
					}
					path := filepath.Join(w.p.DraftDirectory, cur.ID+"-"+kind+".txt")
					err = os.MkdirAll(w.p.DraftDirectory, 0700)
					if err == nil {
						err = atomicDoc(path, []byte(w.material(cur, kind)))
					}
					if err != nil {
						msg := kind + " " + err.Error()
						_ = w.change(cur.ID, "draft_error", func(*recoveryTask) (string, error) { return msg, nil })
						continue
					}
					if err = w.change(cur.ID, "draft", func(t *recoveryTask) (string, error) {
						if t.PreparedKinds == nil {
							t.PreparedKinds = map[string]bool{}
						}
						if t.PreparedKinds[kind] {
							return "", nil
						}
						t.PreparedKinds[kind] = true
						t.Reports++
						if kind == "google" {
							t.Prepared = time.Now().UTC().Format(time.RFC3339)
							if t.State == "MAINTAINING" {
								t.State = "CORRECTION_PREPARED"
							}
						}
						return kind + " draft generated locally", nil
					}); err != nil {
						return err
					}
				}
				break
			}
		}
	}
	return nil
}
