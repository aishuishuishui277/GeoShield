package main

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"time"
)

type PoolPolicy struct {
	RecoveryGate, RecoveryNode                     string `json:",omitempty"`
	Mode, Target, MaintenanceOutlet                string
	AuthorizedCountries                            []string
	Groups                                         [][]string
	FailureRounds, RecoveryRounds, RecoverySeconds int
	ReturnToPrimary                                bool
	Spare                                          *SparePolicy
}
type pathHealth struct {
	PolicyFailures                                                                                        int
	Outlet, Operation, IP, Kind, Identity, Geo, Country, Decision, Business, Level, Source, State, Reason string
	Countries                                                                                             map[string]string
	Family, Failures, Good                                                                                int
	Active                                                                                                bool
	Checked, GoodSince, FailureSince, LastSwitch, CooldownUntil                                           time.Time
}
type savedChoice struct {
	Outlet, IP string
	At         time.Time
}
type period struct {
	Counts       map[string]int64
	NewAddresses map[string]bool `json:",omitempty"`
}
type poolState struct {
	NativeReturns       []poolEvent `json:",omitempty"`
	Fingerprint         string
	Choices             map[string]savedChoice
	Health              map[string]map[string]*pathHealth
	Periods             map[string]*period
	RetryAfter          time.Time
	MaintenanceFailures int
	LastMaintenance     string
}
type poolManager struct {
	g                   *sandboxGateway
	policy              PoolPolicy
	groups              [][]string
	state               poolState
	stateFile, loadNote string
	resource            *spareProcess
}

func newPool(g *sandboxGateway, p PoolPolicy) (*poolManager, error) {
	if p.Mode == "" {
		p.Mode = "strict"
	}
	if p.Target == "" {
		p.Target = "JP"
	}
	p.Target = strings.ToUpper(p.Target)
	if !validCC(p.Target) || !slices.Contains([]string{"strict", "preferred", "availability"}, p.Mode) {
		return nil, errors.New("invalid pool target or mode")
	}
	for _, c := range p.AuthorizedCountries {
		if !validCC(c) {
			return nil, fmt.Errorf("invalid authorized country %q", c)
		}
	}
	if p.FailureRounds == 0 {
		p.FailureRounds = 2
	}
	if p.RecoveryRounds == 0 {
		p.RecoveryRounds = 3
	}
	if p.RecoverySeconds == 0 {
		p.RecoverySeconds = 300
	}
	if p.FailureRounds < 1 || p.RecoveryRounds < 1 || p.RecoverySeconds < 0 {
		return nil, errors.New("invalid pool windows")
	}
	if p.MaintenanceOutlet != "" && g.outlets[p.MaintenanceOutlet].Name == "" {
		return nil, errors.New("unknown maintenance outlet")
	}
	m := &poolManager{g: g, policy: p, stateFile: g.runner.db + ".pool.json"}
	seen := map[string]bool{}
	for _, group := range p.Groups {
		if len(group) == 0 {
			return nil, errors.New("empty session group")
		}
		for _, op := range group {
			if _, ok := g.probes[op]; !ok || seen[op] {
				return nil, fmt.Errorf("unknown or duplicate grouped operation %q", op)
			}
			seen[op] = true
		}
		m.groups = append(m.groups, group)
	}
	for _, op := range g.runner.c.Sandbox.Operations {
		if !seen[op] {
			m.groups = append(m.groups, []string{op})
		}
	}
	if p.Spare != nil {
		if err := m.configureSpare(); err != nil {
			return nil, err
		}
	}
	b, _ := json.Marshal(g.runner.c)
	sig := fmt.Sprintf("%x", sha256.Sum256(b))
	m.state = poolState{Fingerprint: sig, Health: map[string]map[string]*pathHealth{}, Choices: map[string]savedChoice{}, Periods: map[string]*period{}}
	var saved poolState
	raw, err := os.ReadFile(m.stateFile)
	if err == nil && json.Unmarshal(raw, &saved) == nil && saved.Fingerprint == sig && saved.Choices != nil && saved.Health != nil && saved.Periods != nil {
		m.state = saved
	} else if !errors.Is(err, os.ErrNotExist) {
		m.loadNote = "state unavailable or configuration changed; primary selected"
	}
	return m, nil
}
func validCC(s string) bool {
	return len(s) == 2 && s[0] >= 'A' && s[0] <= 'Z' && s[1] >= 'A' && s[1] <= 'Z'
}
func (m *poolManager) add(t time.Time, k string, v int64) {
	day := t.UTC().Format("2006-01-02")
	p := m.state.Periods[day]
	if p == nil {
		p = &period{Counts: map[string]int64{}}
		m.state.Periods[day] = p
	}
	p.Counts[k] += v
	for d := range m.state.Periods {
		if d < t.UTC().AddDate(0, 0, -89).Format("2006-01-02") {
			delete(m.state.Periods, d)
		}
	}
}
func (m *poolManager) save() error {
	blob, err := json.Marshal(m.state)
	if err != nil {
		return err
	}
	f, err := os.CreateTemp(filepath.Dir(m.stateFile), ".gs-pool-*")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	if _, err = f.Write(blob); err == nil {
		err = f.Sync()
	}
	cerr := f.Close()
	if err != nil {
		return err
	}
	if cerr != nil {
		return cerr
	}
	return os.Rename(f.Name(), m.stateFile)
}
func poolReport(db string, w io.Writer, days int) error {
	raw, err := os.ReadFile(db + ".pool.json")
	if err != nil {
		return err
	}
	var s poolState
	if err = json.Unmarshal(raw, &s); err != nil {
		return err
	}
	if days > 0 {
		cut := time.Now().UTC().AddDate(0, 0, 1-days).Format("2006-01-02")
		for k := range s.Periods {
			if k < cut {
				delete(s.Periods, k)
			}
		}
	}
	return json.NewEncoder(w).Encode(s)
}

// Product observations and network corroboration remain separate in the record.
func (m *poolManager) country(s Sample, op string) (string, string, map[string]string) {
	obs := map[string]string{}
	prod := map[string]bool{}
	kinds := map[string]string{}
	for _, p := range m.g.runner.c.Probes {
		kinds[p.Name] = p.Kind
	}
	product := m.g.probes[op].Kind
	google := slices.Contains([]string{"youtube-music", "oembed", "search", "youtube-region", "landing", "variations-country"}, product)
	for i, e := range s.Evidence {
		if i == 0 || i == len(s.Evidence)-1 || e.Fixture || e.Code != 200 || !validCC(e.Country) {
			continue
		}
		kind := kinds[e.Name]
		obs[e.Name] = e.Country
		if google && slices.Contains([]string{"variations-country", "youtube-region", "search"}, kind) {
			prod[e.Country] = true
		}
	}
	cf := ""
	if len(s.Evidence) > 0 {
		last := s.Evidence[len(s.Evidence)-1]
		if last.Code == 200 && !last.Fixture {
			cf = strings.ToUpper(traceField(last.Raw, "loc"))
		}
	}
	obs["cloudflare.loc"] = cf
	obs["geofeed"] = s.Metadata.FeedCountry
	obs["registration"] = s.Metadata.RegisteredCountry
	cc := ""
	if len(prod) > 1 {
		return "", "conflicting product observations", obs
	}
	for v := range prod {
		cc = v
	}
	if cc != "" && ((validCC(cf) && cf != cc) || (validCC(s.Metadata.FeedCountry) && s.Metadata.FeedCountry != cc)) {
		return "", "conflicting network and product observations", obs
	}
	if cc != "" && (cf == cc || s.Metadata.FeedCountry == cc) {
		return cc, "corroborated product signal", obs
	}
	if cc == "" && validCC(s.Metadata.FeedCountry) && s.Metadata.FeedCountry == cf {
		return cf, "geofeed and network agree", obs
	}
	return "", "insufficient country evidence", obs
}
func (m *poolManager) decision(cc string) bool {
	return cc == m.policy.Target || (m.policy.Mode != "strict" && validCC(cc) && slices.Contains(m.policy.AuthorizedCountries, cc))
}
func (m *poolManager) violation(cc, reason string) bool {
	return (validCC(cc) && !m.decision(cc)) || strings.HasPrefix(reason, "conflicting ")
}
func (m *poolManager) measure(ctx context.Context, out string, group []string) Sample {
	c := m.g.runner.c
	c.Metadata = false
	c.Probes = nil
	for _, p := range m.g.runner.c.Probes {
		if slices.Contains(group, p.Name) || slices.Contains([]string{"variations-country", "youtube-region", "search"}, p.Kind) {
			c.Probes = append(c.Probes, p)
		}
	}
	o := m.g.outlets[out]
	s := observe(ctx, c, o, m.g.runner.routeFor(o))
	if m.policy.MaintenanceOutlet != "" && m.g.runner.c.Metadata && s.IP != "" {
		s.Metadata = registry(ctx, m.g.runner.c, m.g.runner.routeFor(m.g.outlets[m.policy.MaintenanceOutlet]), s.IP)
	}
	return s
}
func (m *poolManager) accepts(s Sample, group []string) bool {
	for _, op := range group {
		cc, _, _ := m.country(s, op)
		if !usable(s, op) || !m.decision(cc) {
			return false
		}
	}
	return true
}
func (m *poolManager) publish(group []string, to string) {
	m.g.mu.Lock()
	defer m.g.mu.Unlock()
	for _, op := range group {
		m.g.selected[op] = to
	}
}
func (m *poolManager) restore(ctx context.Context) {
	for _, group := range m.groups {
		want := m.state.Choices[group[0]]
		if c := m.g.runner.c.Sandbox.Client; c != nil && c.FixedPrimary && want.Outlet != m.g.runner.c.Sandbox.Primary {
			continue
		}
		if want.IP == "" || m.g.outlets[want.Outlet].Name == "" {
			continue
		}
		match := true
		for _, op := range group {
			v := m.state.Choices[op]
			if v.Outlet != want.Outlet || v.IP != want.IP {
				match = false
			}
		}
		if !match {
			continue
		}
		if m.resource != nil && want.Outlet == m.resource.out.Name {
			continue
		} // Process-owned spare must be reacquired.
		s := m.measure(ctx, want.Outlet, group)
		if s.IP == want.IP && m.accepts(s, group) {
			m.publish(group, want.Outlet)
			m.g.clientObservation(group, s, true)
			m.loadNote = "restored after identity, policy and business verification"
		} else {
			if m.g.runner.c.Sandbox.Client != nil && want.Outlet != m.g.runner.c.Sandbox.Primary {
				m.publish(group, want.Outlet)
				m.loadNote = "saved outlet awaiting verification"
				continue
			}
			for _, op := range group {
				delete(m.state.Choices, op)
			}
			m.loadNote = "saved selection failed fresh checks"
		}
	}
}
func (m *poolManager) record(s Sample, op string, now time.Time) {
	if m.state.Health[s.Outlet] == nil {
		m.state.Health[s.Outlet] = map[string]*pathHealth{}
	}
	table := m.state.Health[s.Outlet]
	h := table[op]
	if h == nil {
		h = &pathHealth{}
		table[op] = h
	}
	oldIP, oldCC := h.IP, h.Country
	if s.Identity == "VERIFIED" && s.IP != "" {
		if oldIP != "" && oldIP != s.IP {
			m.add(now, s.Outlet+"/"+op+"/ip_changes", 1)
			h.Failures = 0
			h.Good = 0
			h.FailureSince = time.Time{}
		}
		if oldIP != "" && oldIP != s.IP {
			h.PolicyFailures = 0
		}
		h.IP = s.IP
	}
	e := operationEvidence(s, op)
	cc, why, obs := m.country(s, op)
	h.Outlet = s.Outlet
	h.Operation = op
	h.Family = s.Family
	h.Kind = s.Kind
	h.Checked = now
	h.Geo = s.Geo
	h.Identity = s.Identity
	h.Countries = obs
	h.Country = cc
	h.Decision = why
	h.Business = e.Status
	h.Level = e.Level
	h.Source = e.PathEvidence
	h.Reason = s.Reason + " " + e.Detail
	if oldCC != "" && cc != "" && oldCC != cc {
		m.add(now, s.Outlet+"/"+op+"/country_changes", 1)
	}
	h.Active = m.g.active(op) == s.Outlet
	key := s.Outlet + "/" + op + "/"
	m.add(now, key+"samples", 1)
	if usable(s, op) && m.violation(cc, why) {
		h.PolicyFailures++
	} else {
		h.PolicyFailures = 0
	}
	switch {
	case usable(s, op):
		m.add(now, key+"available", 1)
		h.Failures = 0
		if !h.FailureSince.IsZero() {
			m.add(now, key+"observed_failure_to_success_ms", now.Sub(h.FailureSince).Milliseconds())
			h.FailureSince = time.Time{}
		}
		if m.decision(cc) {
			if h.Good == 0 {
				h.GoodSince = now
			}
			h.Good++
			h.State = "STANDBY"
			if h.Active {
				h.State = "ACTIVE"
			}
		} else {
			h.Good = 0
			h.State = "DEGRADED"
			m.add(now, key+"policy_rejected_samples", 1)
		}
	case slices.Contains(s.FailedOperations, op):
		m.add(now, key+"failed", 1)
		h.Good = 0
		h.Failures++
		if h.FailureSince.IsZero() {
			h.FailureSince = now
		}
		h.State = "DEGRADED"
		if h.Failures >= m.policy.FailureRounds {
			h.State = "UNAVAILABLE"
		}
	default:
		h.State = "DEGRADED"
		h.Good = 0
		h.Failures = 0
		m.add(now, key+"unknown", 1)
	}
}

type poolEvent struct {
	Action, From, To, IP, Reason string
	Group                        []string
	At                           time.Time
}

func (m *poolManager) reconcile(ctx context.Context, group []string, samples map[string]Sample, emit func(any) error) error {
	from := m.g.active(group[0])
	cur := samples[from]
	m.g.clientObservation(group, cur, false)
	if c := m.g.runner.c.Sandbox.Client; c != nil && c.FixedPrimary {
		return nil
	}
	primary := m.g.runner.c.Sandbox.Primary
	failed := false
	recovery := m.policy.ReturnToPrimary && from != primary
	curHealthy := true
	for _, op := range group {
		h := m.state.Health[from][op]
		if h != nil && (h.Failures >= m.policy.FailureRounds || h.PolicyFailures >= m.policy.FailureRounds) {
			failed = true
		}
		if !usable(cur, op) {
			curHealthy = false
		}
		ph := m.state.Health[primary][op]
		if ph == nil || ph.Good < m.policy.RecoveryRounds || time.Since(ph.GoodSince) < time.Duration(m.policy.RecoverySeconds)*time.Second {
			recovery = false
		}
	}
	if !failed && !recovery {
		if curHealthy && m.accepts(cur, group) {
			for _, op := range group {
				prior := m.state.Choices[op]
				m.state.Choices[op] = savedChoice{from, cur.IP, prior.At}
			}
		}
		return nil
	}
	oldIP := m.state.Choices[group[0]].IP
	if cur.Identity == "VERIFIED" {
		oldIP = cur.IP
	}
	if oldIP == "" {
		oldIP = m.state.Health[from][group[0]].IP
	}
	if oldIP == "" {
		oldIP = m.g.outlets[from].ExpectedIP
	}
	order := []string{}
	for _, o := range m.cycleRunner().c.Outlets {
		if o.Disabled || o.Name == from || (!failed && o.Name != primary) {
			continue
		}
		s := samples[o.Name]
		if o.Name == primary && from != primary && !m.recoveryAllows(s) {
			continue
		}
		if !m.accepts(s, group) || s.IP == oldIP {
			continue
		}
		blocked := false
		for _, op := range group {
			if h := m.state.Health[o.Name][op]; h != nil && time.Now().Before(h.CooldownUntil) {
				blocked = true
			}
		}
		if blocked {
			continue
		}
		if o.Role == "candidate" {
			all := true
			for _, op := range group {
				if !slices.Contains(s.Recommended, op) {
					all = false
				}
			}
			if !all {
				continue
			}
		}
		order = append(order, o.Name)
	}
	rank := func(n string) int {
		s := samples[n]
		v := 0
		cc, _, _ := m.country(s, group[0])
		if m.policy.Mode == "preferred" && cc != m.policy.Target {
			v += 4
		}
		if s.Role != "native" {
			v += 2
		}
		if n != primary {
			v++
		}
		return v
	}
	sort.SliceStable(order, func(i, j int) bool { return rank(order[i]) < rank(order[j]) })
	if len(order) > 0 && failed {
		old := m.measure(ctx, from, group)
		still := false
		for _, op := range group {
			cc, why, _ := m.country(old, op)
			if slices.Contains(old.FailedOperations, op) || (usable(old, op) && m.violation(cc, why)) {
				still = true
			}
		}
		if !still {
			return nil
		}
		if old.Identity == "VERIFIED" {
			oldIP = old.IP
		}
	}
	seenIPs := map[string]bool{}
	for _, to := range order {
		if seenIPs[samples[to].IP] {
			continue
		}
		seenIPs[samples[to].IP] = true
		if err := ctx.Err(); err != nil {
			return err
		}
		pre := samples[to]
		if oldIP == "" || pre.IP == oldIP {
			continue
		}
		if err := emit(poolEvent{"trial_started", from, to, pre.IP, "private validation", group, time.Now().UTC()}); err != nil {
			return err
		}
		trial := m.measure(ctx, to, group)
		if trial.IP != pre.IP || !m.accepts(trial, group) || (to == primary && !m.recoveryAllows(trial)) {
			for _, op := range group {
				h := m.state.Health[to][op]
				h.CooldownUntil = time.Now().UTC().Add(time.Duration(m.g.runner.c.SuspectIntervalSeconds) * time.Second)
				h.State = "DEGRADED"
				h.Reason = "private trial failed: " + trial.Reason + " " + operationEvidence(trial, op).Detail
			}
			if err := emit(poolEvent{"rolled_back", from, to, trial.IP, "private trial failed; published path retained: " + trial.Reason, group, time.Now().UTC()}); err != nil {
				return err
			}
			continue
		}
		at := time.Now().UTC()
		m.publish(group, to)
		m.g.clientObservation(group, trial, true)
		if to == primary && m.policy.RecoveryGate != "" {
			m.state.NativeReturns = append(m.state.NativeReturns, poolEvent{"native_return", from, to, trial.IP, "private trial committed", group, at})
			if len(m.state.NativeReturns) > 128 {
				m.state.NativeReturns = m.state.NativeReturns[len(m.state.NativeReturns)-128:]
			}
		}
		for _, op := range group {
			m.state.Choices[op] = savedChoice{to, trial.IP, at}
			prev := m.state.Health[from][op]
			prev.LastSwitch = at
			prev.Active = false
			if prev.State == "ACTIVE" {
				prev.State = "STANDBY"
			}
			next := m.state.Health[to][op]
			next.Active = true
			next.State = "ACTIVE"
			next.LastSwitch = at
			m.add(at, op+"/switches", 1)
			if !prev.FailureSince.IsZero() {
				m.add(at, op+"/observed_recovery_ms", at.Sub(prev.FailureSince).Milliseconds())
			}
		}
		return emit(poolEvent{"committed", from, to, trial.IP, "fresh group verification passed", group, at})
	}
	if failed {
		return emit(poolEvent{"no_usable_alternative", from, from, oldIP, "no eligible verified path", group, time.Now().UTC()})
	}
	return nil
}
func (m *poolManager) step(ctx context.Context, samples map[string]Sample, emit func(any) error) error {
	now := time.Now().UTC()
	if m.loadNote != "" {
		if err := emit(map[string]string{"startup": m.loadNote}); err != nil {
			return err
		}
		m.loadNote = ""
	}
	for _, s := range samples {
		for _, op := range m.g.runner.c.Sandbox.Operations {
			m.record(s, op, now)
		}
	}
	for _, group := range m.groups {
		if err := m.reconcile(ctx, group, samples, emit); err != nil {
			return err
		}
	}
	if err := m.maintain(ctx, samples, emit); err != nil {
		return err
	}
	if err := m.save(); err != nil {
		if e := emit(map[string]string{"state_write_error": err.Error()}); e != nil {
			return e
		}
	}
	return emit(map[string]any{"health": m.state.Health, "retry_after": m.state.RetryAfter, "maintenance": m.state.LastMaintenance})
}
