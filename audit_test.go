package main

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestBusinessFailureWithUnknownGeo(t *testing.T) {
	f := setup(t)
	f.c.Outlets[0].Country = ""
	f.mu.Lock()
	f.business["native4"] = 503
	f.mu.Unlock()
	for i := 1; i <= 2; i++ {
		z := f.cycle(t, "monitor")
		t.Logf("round=%d geo=%s business=%s outlets=%d", i, z["native4"].Geo, evidence(t, z["native4"], "business").Status, len(z))
		if i == 1 {
			eq(t, len(z), 2)
		} else {
			eq(t, len(z), 4)
			eq(t, z["vps"].Recommended, []string{"search", "business"})
		}
	}
	f.mu.Lock()
	f.business["native4"] = 0
	f.mu.Unlock()
	eq(t, len(f.cycle(t, "monitor")), 2)
}
func TestBoundedSamples(t *testing.T) {
	cfgFile := filepath.Join(t.TempDir(), "cfg.json")
	if err := os.WriteFile(cfgFile, []byte(`{"HistoryLimit":4}`), 0600); err != nil {
		t.Fatal(err)
	}
	cfg, err := configuration(cfgFile)
	if err != nil {
		t.Fatal(err)
	}
	db := filepath.Join(t.TempDir(), "db")
	for i := 0; i < 12; i++ {
		s := Sample{Outlet: "test", IP: fmt.Sprintf("192.0.2.%d", i+1), Started: time.Unix(int64(i+1), 0), Family: 4, Geo: "UNKNOWN"}
		if err = persist(db, &s, cfg); err != nil {
			t.Fatal(err)
		}
	}
	var n int
	if err = readSamples(db, false, 0, func(Sample) error { n++; return nil }); err != nil {
		t.Fatal(err)
	}
	t.Logf("after 12 distinct IP samples retained %d", n)
	eq(t, n, 4)
}
func TestServiceReportsDifferentSource(t *testing.T) {
	f := setup(t)
	f.c.Outlets = f.c.Outlets[:1]
	f.c.Outlets = append(f.c.Outlets, Outlet{Name: "vps", Kind: "vps", Family: 4, Role: "candidate", Source: "127.0.0.3", ExpectedIP: f.ips["vps"]})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { fmt.Fprint(w, `{"success":true,"client_ip":"1.1.1.1"}`) }))
	defer srv.Close()
	var p Probe
	if err := json.Unmarshal([]byte(`{"Name":"target","Kind":"custom","SuccessPath":"success","ClientIPPath":"client_ip"}`), &p); err != nil {
		t.Fatal(err)
	}
	p.URL = srv.URL
	f.c.Probes = append(f.c.Probes, p)
	s := f.cycle(t, "test")["vps"]
	eq(t, s.Identity, "VERIFIED")
	eq(t, evidence(t, s, "target").Status, "AVAILABLE")
	t.Logf("echo identity=%s service reported native IP; recommendations=%v", s.Identity, s.Recommended)
	eq(t, s.Recommended, []string{"search", "business"})
}
func TestInvalidProxyAndInterfaceNoDirectFallback(t *testing.T) {
	reached := make(chan bool, 1)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { reached <- true }))
	defer srv.Close()
	for _, o := range []Outlet{{Family: 4, Kind: "http", ProxyEnv: "GEOSHIELD_TEST_EMPTY_PROXY"}, {Family: 4, Kind: "socks5", Proxy: "socks5://127.0.0.1:0"}, {Family: 4, Interface: "gs-missing-test"}, {Family: 6}} {
		r := route{out: o, timeout: time.Second}
		e := r.fetch(context.Background(), Probe{URL: srv.URL})
		if e.Code != 0 {
			t.Fatal(e)
		}
	}
	eq(t, len(reached), 0)
}
func TestSharedEchoListsAllNativeComparisons(t *testing.T) {
	s := Sample{Role: "candidate", Identity: "VERIFIED", IP: "1.0.0.1", Available: []string{"A"}}
	recommendation(&s, map[string]Sample{"n4": {Identity: "VERIFIED", IP: s.IP, Evidence: []Evidence{{Name: "echo-before", Code: 200, Raw: s.IP}}}, "n6": {Identity: "UNKNOWN"}})
	eq(t, len(s.Recommended), 0)
	eq(t, s.UnverifiedNative, []string{"n6"})
	if !strings.Contains(s.RecommendationNote, "n4") {
		t.Fatal(s.RecommendationNote)
	}
}
