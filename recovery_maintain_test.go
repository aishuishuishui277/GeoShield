package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"math"
	"math/rand/v2"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestMaintenanceGoogleActionsJitterAndLocale(t *testing.T) {
	cfg := resolveMaintenancePolicy(nil, "JP", "/tmp/test.db")
	rng := rand.New(rand.NewPCG(42, 99))

	for round := 0; round < 20; round++ {
		actions := buildGoogleActions(cfg, "JP", rng)
		if len(actions) < cfg.GoogleMinActions || len(actions) > cfg.GoogleMaxActions {
			t.Fatalf("round %d: got %d actions, want %d..%d", round, len(actions), cfg.GoogleMinActions, cfg.GoogleMaxActions)
		}
		mapsSeen := 0
		for _, a := range actions {
			if a.UserAgent == "" {
				t.Fatalf("expected rotated User-Agent on %s", a.Name)
			}
			if a.AcceptLanguage != cfg.Locale {
				t.Fatalf("got Accept-Language %q, want %q", a.AcceptLanguage, cfg.Locale)
			}
			if strings.HasPrefix(a.Name, "google-maps-") {
				mapsSeen++
				u, err := url.Parse(a.URL)
				if err != nil {
					t.Fatal(err)
				}
				coords := strings.Split(u.Query().Get("query"), ",")
				if len(coords) != 2 {
					t.Fatalf("invalid maps coords: %q", u.Query().Get("query"))
				}
				lat, err1 := strconv.ParseFloat(coords[0], 64)
				lon, err2 := strconv.ParseFloat(coords[1], 64)
				if err1 != nil || err2 != nil {
					t.Fatalf("unparseable coords %v", coords)
				}
				if math.Abs(lat-cfg.CenterLat) > cfg.CoordJitterDeg+1e-6 {
					t.Fatalf("lat %.6f outside jitter range around %.6f", lat, cfg.CenterLat)
				}
				if math.Abs(lon-cfg.CenterLon) > cfg.CoordJitterDeg+1e-6 {
					t.Fatalf("lon %.6f outside jitter range around %.6f", lon, cfg.CenterLon)
				}
			}
		}
		if mapsSeen < 1 {
			t.Fatalf("round %d: expected at least one maps action", round)
		}
	}
}

func TestMaintenanceTrustActionsAndModuleSelection(t *testing.T) {
	cfg := resolveMaintenancePolicy(nil, "JP", "/tmp/test.db")
	rng := rand.New(rand.NewPCG(7, 13))

	actions := buildTrustActions(cfg, rng)
	if len(actions) < cfg.TrustMinActions || len(actions) > cfg.TrustMaxActions {
		t.Fatalf("got %d trust actions, want %d..%d", len(actions), cfg.TrustMinActions, cfg.TrustMaxActions)
	}
	seen := map[string]bool{}
	for _, a := range actions {
		if seen[a.URL] {
			t.Fatalf("duplicate trust URL %s", a.URL)
		}
		seen[a.URL] = true
	}

	googleCount := 0
	trustCount := 0
	for i := 0; i < 1000; i++ {
		m, err := selectMaintenanceModule(cfg, "auto", rng)
		if err != nil {
			t.Fatal(err)
		}
		if m == "google" {
			googleCount++
		} else if m == "trust" {
			trustCount++
		}
	}
	if googleCount < 600 || googleCount > 800 || trustCount < 200 || trustCount > 400 {
		t.Fatalf("unexpected 70/30 distribution: google=%d trust=%d", googleCount, trustCount)
	}

	m, err := selectMaintenanceModule(cfg, "trust", rng)
	if err != nil || m != "trust" {
		t.Fatalf("forced module got (%q, %v), want trust", m, err)
	}

	falseVal := false
	onlyGoogle := resolveMaintenancePolicy(&MaintenancePolicy{TrustEnabled: &falseVal}, "JP", "/tmp/test.db")
	for i := 0; i < 20; i++ {
		if m, err := selectMaintenanceModule(onlyGoogle, "auto", rng); err != nil || m != "google" {
			t.Fatalf("expected google only, got (%q, %v)", m, err)
		}
	}

	none := resolveMaintenancePolicy(&MaintenancePolicy{GoogleEnabled: &falseVal, TrustEnabled: &falseVal}, "JP", "/tmp/test.db")
	if _, err := selectMaintenanceModule(none, "auto", rng); err == nil {
		t.Fatal("expected error when both modules are disabled")
	}
}

func TestMaintenanceRedirectsCircuitBreakerAndProbeIsolation(t *testing.T) {
	w, o, _ := replayTask(t)
	var activityHits atomic.Int32
	var probeUA atomic.Value
	var activityUA atomic.Value

	srv := httptest.NewServer(http.HandlerFunc(func(out http.ResponseWriter, req *http.Request) {
		switch req.URL.Path {
		case "/before":
			fmt.Fprint(out, "1.1.1.1")
		case "/after":
			fmt.Fprint(out, "ip=1.1.1.1\nwarp=off\n")
		case "/redir":
			activityUA.Store(req.Header.Get("User-Agent"))
			http.Redirect(out, req, "/landed?ok=1", http.StatusFound)
		case "/landed":
			activityHits.Add(1)
			out.WriteHeader(http.StatusOK)
			fmt.Fprint(out, "ok")
		case "/limited":
			activityHits.Add(1)
			out.WriteHeader(http.StatusTooManyRequests)
			fmt.Fprint(out, "Our systems have detected unusual traffic")
		case "/never":
			activityHits.Add(1)
			out.WriteHeader(http.StatusOK)
		case "/music":
			probeUA.Store(req.Header.Get("User-Agent"))
			fmt.Fprint(out, `<html><head><title>YouTube Music</title></head><body>WEB_REMIX ytmusic-app</body></html>`)
		case "/accounts-redir":
			http.Redirect(out, req, "https://accounts.google.com/ServiceLogin", http.StatusFound)
		default:
			out.WriteHeader(http.StatusOK)
		}
	}))
	defer srv.Close()

	// Test redirect following and stopping before accounts.google.com.
	r := w.routeFor(o)
	ev, hops := fetchActivityWithRedirects(context.Background(), r.fetch, Probe{Name: "redir", URL: srv.URL + "/redir", Kind: "landing"}, true, 3)
	if ev.Code != 200 || hops != 1 {
		t.Fatalf("redirect follow got code=%d hops=%d, want 200 and 1", ev.Code, hops)
	}
	evAcct, hopsAcct := fetchActivityWithRedirects(context.Background(), r.fetch, Probe{Name: "acct", URL: srv.URL + "/accounts-redir", Kind: "landing"}, true, 3)
	if evAcct.Code != 302 || hopsAcct != 0 {
		t.Fatalf("accounts redirect should not be followed: code=%d hops=%d", evAcct.Code, hopsAcct)
	}

	// Test round circuit breaker on 429 + clean probe UA isolation.
	activityHits.Store(0)
	override := resolveMaintenancePolicy(nil, "JP", w.db)
	override.TrustURLs = []string{srv.URL + "/redir", srv.URL + "/limited", srv.URL + "/never"}
	override.TrustMinActions = 3
	override.TrustMaxActions = 3
	override.StepMinSeconds = 0
	override.StepMaxSeconds = 0

	w.c.Outlets = []Outlet{o}
	w.c.EchoBefore = srv.URL + "/before"
	w.c.EchoAfter = srv.URL + "/after"
	w.c.Probes = []Probe{{Name: "YouTube Music region page", URL: srv.URL + "/music", Kind: "youtube-music"}}

	task := recoveryTask{
		ID:        "task-jp-v4",
		Node:      w.p.Node,
		Outlet:    o.Name,
		Family:    o.Family,
		Source:    o.Source,
		Interface: o.Interface,
		IP:        o.ExpectedIP,
		Target:    "JP",
		State:     "MAINTAINING",
		Incidents: 1,
	}

	var buf bytes.Buffer
	opts := maintenanceRoundOptions{
		Module:    "trust",
		StepSleep: func(context.Context, time.Duration) error { return nil },
		RNG:       rand.New(rand.NewPCG(1, 2)),
		Override:  &override,
	}
	if err := w.maintainRound(context.Background(), task, opts, &buf); err != nil {
		t.Fatal(err)
	}

	var parsed struct {
		Verified          bool                    `json:"verified"`
		Module            string                  `json:"module"`
		ActionsSent       int                     `json:"actions_sent"`
		RateLimited       bool                    `json:"rate_limited"`
		ChallengeDetected bool                    `json:"challenge_detected"`
		ProbeSummary      maintenanceProbeSummary `json:"probe_summary"`
	}
	if err := json.Unmarshal(buf.Bytes(), &parsed); err != nil {
		t.Fatalf("invalid json: %v\n%s", err, buf.String())
	}
	if !parsed.Verified || parsed.Module != "trust" || !parsed.RateLimited || !parsed.ChallengeDetected {
		t.Fatalf("unexpected round output: %s", buf.String())
	}
	if parsed.ActionsSent > 3 {
		t.Fatalf("too many actions sent: %d", parsed.ActionsSent)
	}
	if parsed.ProbeSummary.YouTubeMusicStatus != "AVAILABLE" || !parsed.ProbeSummary.TargetMatched {
		t.Fatalf("expected isolated probe AVAILABLE and matched, got: %+v", parsed.ProbeSummary)
	}
	gotProbeUA, _ := probeUA.Load().(string)
	if !strings.Contains(gotProbeUA, "Chrome/124.0.0.0") {
		t.Fatalf("probe UA was polluted or unexpected: %q", gotProbeUA)
	}
}

func TestMaintenanceStrictNativeBindingAbortsOnMismatch(t *testing.T) {
	w, o, _ := replayTask(t)
	var activityHits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(out http.ResponseWriter, req *http.Request) {
		switch req.URL.Path {
		case "/before":
			fmt.Fprint(out, "8.8.8.8") // Does not match expected 1.1.1.1
		default:
			activityHits.Add(1)
			out.WriteHeader(http.StatusOK)
		}
	}))
	defer srv.Close()

	override := resolveMaintenancePolicy(nil, "JP", w.db)
	override.TrustURLs = []string{srv.URL + "/a", srv.URL + "/b"}
	override.TrustMinActions = 2
	override.TrustMaxActions = 2
	w.c.Outlets = []Outlet{o}
	w.c.EchoBefore = srv.URL + "/before"
	w.c.EchoAfter = srv.URL + "/after"

	task := recoveryTask{
		ID:        "task-mismatch",
		Node:      w.p.Node,
		Outlet:    o.Name,
		Family:    o.Family,
		Source:    o.Source,
		Interface: o.Interface,
		IP:        o.ExpectedIP,
		Target:    "JP",
		State:     "MAINTAINING",
		Incidents: 1,
	}

	var buf bytes.Buffer
	if err := w.maintainRound(context.Background(), task, maintenanceRoundOptions{
		Module:    "trust",
		StepSleep: func(context.Context, time.Duration) error { return nil },
		Override:  &override,
	}, &buf); err != nil {
		t.Fatal(err)
	}
	if activityHits.Load() != 0 {
		t.Fatalf("sent %d activity requests despite echo-before IP mismatch", activityHits.Load())
	}
	var parsed struct {
		Verified    bool `json:"verified"`
		ActionsSent int  `json:"actions_sent"`
	}
	if err := json.Unmarshal(buf.Bytes(), &parsed); err != nil {
		t.Fatal(err)
	}
	if parsed.Verified || parsed.ActionsSent != 0 {
		t.Fatalf("expected verified=false actions_sent=0, got %s", buf.String())
	}
}

func TestMaintenanceAntiOverlapLock(t *testing.T) {
	lockPath := filepath.Join(t.TempDir(), "maintain.lock")
	first, err := acquireMaintainLock(lockPath)
	if err != nil {
		t.Fatalf("first lock failed: %v", err)
	}
	defer releaseMaintainLock(first)

	second, err := acquireMaintainLock(lockPath)
	if err != errMaintainLockBusy {
		if second != nil {
			releaseMaintainLock(second)
		}
		t.Fatalf("expected errMaintainLockBusy, got (%v, %v)", second, err)
	}

	releaseMaintainLock(first)
	first = nil

	third, err := acquireMaintainLock(lockPath)
	if err != nil {
		t.Fatalf("re-acquire after release failed: %v", err)
	}
	releaseMaintainLock(third)
}

func TestMaintenancePolicyValidationAndLoopCancel(t *testing.T) {
	badLat := 95.0
	if err := validateMaintenancePolicy(&MaintenancePolicy{CenterLat: &badLat}); err == nil {
		t.Fatal("expected error for invalid CenterLat")
	}
	if err := validateMaintenancePolicy(&MaintenancePolicy{IntervalSeconds: 30}); err == nil {
		t.Fatal("expected error for IntervalSeconds < 60")
	}
	if err := validateMaintenancePolicy(&MaintenancePolicy{GoogleWeight: 101}); err == nil {
		t.Fatal("expected error for GoogleWeight > 100")
	}
	if err := validateMaintenancePolicy(&MaintenancePolicy{CoordJitterDeg: 0.9}); err == nil {
		t.Fatal("expected error for CoordJitterDeg > 0.5")
	}
	if err := validateMaintenancePolicy(&MaintenancePolicy{TrustURLs: []string{"ftp://bad.example"}}); err == nil {
		t.Fatal("expected error for non-http TrustURL")
	}

	w, _, _ := replayTask(t)
	ctx, cancel := context.WithCancel(context.Background())
	go func() {
		time.Sleep(50 * time.Millisecond)
		cancel()
	}()
	var buf bytes.Buffer
	err := w.maintainLoop(ctx, "", "auto", false, 1200, 0, true, filepath.Join(t.TempDir(), "loop.lock"), &buf)
	if err != context.Canceled {
		t.Fatalf("expected context.Canceled, got %v", err)
	}
	if !strings.Contains(buf.String(), `"event":"idle"`) {
		t.Fatalf("expected idle event on empty DB, got: %s", buf.String())
	}
}

func TestMaintenanceCLIOneShotIdleAndValidation(t *testing.T) {
	dir := t.TempDir()
	cfg := defaults()
	cfg.Recovery = &RecoveryPolicy{
		Node:   "jp-test",
		Target: "JP",
		Maintenance: &MaintenancePolicy{
			Enabled:         true,
			IntervalSeconds: 1200,
			JitterSeconds:   60,
			GoogleWeight:    70,
		},
	}
	raw, err := json.Marshal(cfg)
	if err != nil {
		t.Fatal(err)
	}
	cfgPath := filepath.Join(dir, "config.json")
	if err := os.WriteFile(cfgPath, raw, 0600); err != nil {
		t.Fatal(err)
	}
	dbPath := filepath.Join(dir, "native.db")

	var out bytes.Buffer
	if err := run(context.Background(), []string{"recovery", "maintain", "--config", cfgPath, "--db", dbPath, "--once", "--no-jitter"}, &out); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), `"event":"idle"`) {
		t.Fatalf("expected idle JSON line, got: %s", out.String())
	}
	if err := run(context.Background(), []string{"recovery", "maintain", "--config", cfgPath, "--db", dbPath, "--once", "--interval", "10"}, &out); err == nil {
		t.Fatal("expected validation error for --interval 10")
	}
}
