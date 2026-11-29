package main

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"net/netip"
	"sort"
	"strings"
	"time"
)

type PrecheckTrigger struct {
	Outlet    string
	Reason    string
	Operation string `json:",omitempty"`
}
type Sample struct {
	SourceVerifiedRecommended                                                                                  []string
	PrecheckTriggers                                                                                           []PrecheckTrigger
	monitorCandidates                                                                                          bool
	FailedOperations, BusinessTriggers                                                                         []string
	ComparedNative, UnverifiedNative                                                                           []string
	Changes                                                                                                    []string
	Schema                                                                                                     int
	Outlet, Role, Kind, Interface, Source, DNS, ExpectedIP, ExpectedCountry, IP, Identity, Geo, Reason, Policy string
	Family                                                                                                     int
	Started                                                                                                    time.Time
	DurationMS                                                                                                 int64
	Evidence                                                                                                   []Evidence
	Metadata                                                                                                   Registry
	Timeline                                                                                                   Incident
	Available                                                                                                  []string
	Recommended                                                                                                []string
	RecommendationNote                                                                                         string
}
type Incident struct {
	SuspectedStreak                                                                int
	LastSuspectPrecheck                                                            time.Time
	FailureStreak                                                                  map[string]int `json:",omitempty"`
	Active                                                                         bool
	Bad, Good                                                                      int
	LastObservation, FirstAbnormal, LastNormal, Confirmed, RecoverySeen, Recovered time.Time
	LastCountry                                                                    string
}

func (s *Sample) identity(first, last Evidence) {
	a, ok := echoIP(first)
	b, ok2 := echoIP(last)
	s.Identity = "UNKNOWN"
	if ok {
		s.IP = a.String()
	} else if ok2 {
		s.IP = b.String()
	}
	if !ok || !ok2 {
		s.Reason = "incomplete public IP echoes"
		return
	}
	if a != b || family(a) != s.Family {
		s.Identity = "MISMATCH"
		s.Reason = "echoes disagree or destination family translated"
		return
	}
	if s.ExpectedIP != "" && !expected(s.ExpectedIP, a) {
		s.Identity = "MISMATCH"
		s.Reason = "observed IP differs from expectation"
		return
	}
	warp := traceField(last.Raw, "warp")
	if (s.Kind == "warp" && warp != "on" && warp != "plus") || (s.Role == "native" && (warp == "on" || warp == "plus")) {
		s.Identity = "MISMATCH"
		s.Reason = "Cloudflare trace conflicts with route"
		return
	}
	s.Identity = "OBSERVED"
	if s.ExpectedIP != "" || s.Kind == "warp" && (warp == "on" || warp == "plus") {
		s.Identity = "VERIFIED"
	}
}
func observe(ctx context.Context, c Config, o Outlet, r route) Sample {
	s := Sample{Schema: 1, Started: time.Now().UTC(), Outlet: o.Name, Role: o.Role, Kind: o.Kind, Interface: o.Interface, Source: o.Source, DNS: "system resolver; target A/AAAA pinned before proxy", Family: o.Family, ExpectedIP: o.ExpectedIP, ExpectedCountry: strings.ToUpper(o.Country), Geo: "UNKNOWN", Identity: "UNKNOWN"}
	policy, _ := json.Marshal([]any{o, c.Probes, c.ConfirmRounds, c.RecoveryRounds, c.RecoverySeconds, c.EchoBefore, c.EchoAfter})
	s.Policy = fmt.Sprintf("%x", sha256.Sum256(policy))
	if err := o.check(); err != nil {
		s.Reason = err.Error()
		return s
	}
	first := r.fetch(ctx, Probe{Name: "echo-before", URL: c.EchoBefore, Kind: "echo"})
	s.Evidence = append(s.Evidence, first)
	var regions []string
	var traceIPs []netip.Addr
	conflict := false
	countryByKind := map[string]string{}
	networkFailures := 0
	regionProbes := 0
	seen := map[string]bool{}
	for _, p := range c.Probes {
		if ctx.Err() != nil {
			break
		}
		ev := r.fetch(ctx, p)
		s.Evidence = append(s.Evidence, ev)
		if p.Kind == "search" || p.Kind == "youtube-region" {
			regionProbes++
			if old := countryByKind[p.Kind]; old != "" && ev.Country != "" && old != ev.Country {
				conflict = true
			}
			if ev.Country != "" {
				countryByKind[p.Kind] = ev.Country
			}
			if ev.Status == "NETWORK_ERROR" {
				networkFailures++
			}
			if ev.Country != "" && !seen[p.Kind] {
				regions = append(regions, ev.Country)
				seen[p.Kind] = true
			}
		}
		if p.Kind == "trace" {
			if ip, ok := echoIP(ev); ok {
				traceIPs = append(traceIPs, ip)
			}
		}
		switch p.Kind {
		case "search", "oembed", "custom", "trace", "landing", "youtube-music":
			switch ev.Status {
			case "SERVICE_ERROR", "REGION_RESTRICTED", "HTTP_ERROR", "NETWORK_ERROR", "RATE_LIMITED":
				s.FailedOperations = append(s.FailedOperations, p.Name)
			case "AUTH_REQUIRED", "PERMISSION_DENIED":
				if p.SecretEnv != "" && ev.Code > 0 {
					s.FailedOperations = append(s.FailedOperations, p.Name)
				}
			}
		}
		if ev.Status == "AVAILABLE" {
			s.Available = append(s.Available, p.Name)
		}
	}
	last := r.fetch(ctx, Probe{Name: "echo-after", URL: c.EchoAfter, Kind: "echo"})
	s.Evidence = append(s.Evidence, last)
	s.identity(first, last)
	for i := 1; i < len(s.Evidence)-1; i++ {
		e := &s.Evidence[i]
		if e.TargetIP != "" {
			if s.IP == "" {
				e.PathEvidence = "target IP observed; echo missing"
			} else if e.TargetIP == s.IP {
				e.PathEvidence = "target IP matches echo"
			} else {
				e.PathEvidence = "target IP differs from echo"
			}
		} else if e.PathEvidence == "" && e.Status == "AVAILABLE" {
			e.PathEvidence = "operation observed; target source IP unverified"
		}
	}
	for i := range s.Evidence {
		e := &s.Evidence[i]
		if e.Code > 0 {
			e.Level = "L1"
		}
		if e.Status == "AVAILABLE" {
			e.Level = "L2"
			if e.PathEvidence == "target IP matches echo" {
				e.Level = "L3"
			}
		}
	}
	for _, ip := range traceIPs {
		if s.IP != "" && s.IP != ip.String() {
			s.Identity = "MISMATCH"
			s.Reason = "business trace differs from boundary echoes"
		}
	}
	switch {
	case regionProbes > 0 && networkFailures == regionProbes:
		s.Geo = "NETWORK_ERROR"
	case s.Identity == "UNKNOWN" || s.Identity == "MISMATCH":
	case s.ExpectedCountry == "":
		s.Reason = "expected country unspecified"
	case conflict:
		s.Geo = "SUSPECTED"
		s.Reason = "conflicting country values within a source"
	case len(regions) == 0:
		s.Reason = "no recognized Google country"
	case len(regions) == 2 && regions[0] == regions[1] && s.Identity == "VERIFIED":
		if regions[0] == s.ExpectedCountry {
			s.Geo = "MATCH"
		} else {
			s.Geo = "DISAGREE"
			s.Reason = regions[0]
		}
	default:
		s.Reason = "country evidence incomplete or public identity unpinned"
		for _, cc := range regions {
			if cc != s.ExpectedCountry {
				s.Geo = "SUSPECTED"
				s.Reason = "single, conflicting or unpinned Google evidence"
				break
			}
		}
	}
	if c.Metadata && s.IP != "" && ctx.Err() == nil {
		s.Metadata = registry(ctx, c, r, s.IP)
	}
	s.DurationMS = time.Since(s.Started).Milliseconds()
	return s
}
func transition(s *Sample, prev Incident, c Config) {
	st := prev
	st.LastObservation = s.Started
	next := map[string]int{}
	for _, name := range s.FailedOperations {
		n := min(prev.FailureStreak[name]+1, c.ConfirmRounds)
		next[name] = n
		if n >= c.ConfirmRounds {
			s.BusinessTriggers = append(s.BusinessTriggers, name)
		}
	}
	st.FailureStreak = next
	switch s.Geo {
	case "DISAGREE":
		if st.Bad == 0 || st.LastCountry != s.Reason {
			st.Bad = 0
			if !st.Active {
				st.FirstAbnormal = s.Started
				st.Confirmed = time.Time{}
				st.Recovered = time.Time{}
			}
		}
		st.Good = 0
		st.RecoverySeen = time.Time{}
		st.Bad++
		st.LastCountry = s.Reason
		s.Geo = "SUSPECTED"
		if st.Bad >= c.ConfirmRounds {
			if !st.Active {
				st.Confirmed = s.Started
			}
			st.Active = true
			s.Geo = "GEO_MISMATCH"
		}
	case "MATCH":
		st.Bad = 0
		s.Geo = "HEALTHY"
		if st.Active {
			if st.Good == 0 {
				st.RecoverySeen = s.Started
			}
			st.Good++
			if st.Good < c.RecoveryRounds || s.Started.Sub(st.RecoverySeen) < time.Duration(c.RecoverySeconds)*time.Second {
				s.Geo = "RECOVERING"
			} else {
				st.Recovered = s.Started
				st.Active = false
			}
		}
		if s.Geo == "HEALTHY" {
			st.LastNormal = s.Started
		}
	default:
		st.Bad = 0
		st.Good = 0
		if st.Active {
			st.RecoverySeen = time.Time{}
		} else if s.Geo == "SUSPECTED" && st.FirstAbnormal.IsZero() {
			st.FirstAbnormal = s.Started
		}
	}
	if s.Role == "native" {
		eligible := s.Geo == "SUSPECTED" && s.Identity == "VERIFIED"
		if !eligible {
			st.SuspectedStreak = 0
			st.LastSuspectPrecheck = time.Time{}
		}
		if s.monitorCandidates {
			if eligible {
				st.SuspectedStreak = min(st.SuspectedStreak+1, c.SuspectRounds)
				if st.SuspectedStreak >= c.SuspectRounds && (st.LastSuspectPrecheck.IsZero() || s.Started.Sub(st.LastSuspectPrecheck).Seconds() >= float64(c.SuspectIntervalSeconds)) {
					s.PrecheckTriggers = append(s.PrecheckTriggers, PrecheckTrigger{Outlet: s.Outlet, Reason: "persistent_suspected"})
					st.LastSuspectPrecheck = s.Started
				}
			}
			if s.Geo == "GEO_MISMATCH" {
				s.PrecheckTriggers = append(s.PrecheckTriggers, PrecheckTrigger{Outlet: s.Outlet, Reason: "confirmed_geo"})
			}
			for _, name := range s.BusinessTriggers {
				s.PrecheckTriggers = append(s.PrecheckTriggers, PrecheckTrigger{Outlet: s.Outlet, Reason: "persistent_business_failure", Operation: name})
			}
		}
	}
	s.Timeline = st
}

// Compare with the native paths actually observed during this same cycle.
func recommendation(s *Sample, natives map[string]Sample) {
	if s.Role != "candidate" {
		return
	}
	if s.Identity != "VERIFIED" {
		s.RecommendationNote = "candidate identity unverified"
		return
	}
	var shared []string
	for name, n := range natives {
		same := n.IP == s.IP
		if len(n.Evidence) > 0 {
			for _, e := range []Evidence{n.Evidence[0], n.Evidence[len(n.Evidence)-1]} {
				if ip, ok := echoIP(e); ok && ip.String() == s.IP {
					same = true
				}
			}
		}
		if same {
			shared = append(shared, name)
		}
		if n.Identity == "VERIFIED" || n.Identity == "OBSERVED" {
			s.ComparedNative = append(s.ComparedNative, name)
		} else {
			s.UnverifiedNative = append(s.UnverifiedNative, name)
		}
	}
	sort.Strings(s.ComparedNative)
	sort.Strings(s.UnverifiedNative)
	sort.Strings(shared)
	if len(shared) > 0 {
		s.RecommendationNote = "shares a native public IP: " + strings.Join(shared, ",") + "; unverified native paths: " + strings.Join(s.UnverifiedNative, ",")
		return
	}
	if len(s.ComparedNative) == 0 {
		s.RecommendationNote = "native public identity incomplete"
		return
	}
	excluded := map[string]bool{}
	for _, e := range s.Evidence {
		if e.Fixture || e.PathEvidence == "target IP differs from echo" || e.PathEvidence == "target IP field missing or invalid" {
			excluded[e.Name] = true
		}
	}
	for _, e := range s.Evidence {
		if e.Status == "AVAILABLE" && e.Level == "L3" && !excluded[e.Name] {
			s.SourceVerifiedRecommended = append(s.SourceVerifiedRecommended, e.Name)
		}
	}
	for _, name := range s.Available {
		if !excluded[name] {
			s.Recommended = append(s.Recommended, name)
		}
	}
	s.RecommendationNote = "operations succeeded; target IP attribution is per probe (PathEvidence); echo IP differs from " + strings.Join(s.ComparedNative, ",")
	if len(s.UnverifiedNative) > 0 {
		s.RecommendationNote += "; unverified native paths: " + strings.Join(s.UnverifiedNative, ",")
	}
}
func validPrefix(prefix, ip string) bool {
	p, e := netip.ParsePrefix(prefix)
	a, err := netip.ParseAddr(ip)
	return e == nil && err == nil && p.Contains(a)
}
