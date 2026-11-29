package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
)

func TestPublicActivityReportsWrittenRateLimitedVisit(t *testing.T) {
	w, o, _ := replayTask(t)
	var hits atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(out http.ResponseWriter, req *http.Request) {
		switch req.URL.Path {
		case "/before":
			fmt.Fprint(out, "1.1.1.1")
		case "/after":
			fmt.Fprint(out, "ip=1.1.1.1\nwarp=off\n")
		default:
			hits.Add(1)
			out.WriteHeader(http.StatusTooManyRequests)
			fmt.Fprint(out, "Our systems have detected unusual traffic")
		}
	}))
	defer server.Close()
	original := japanPublicPages
	defer func() { japanPublicPages = original }()
	page := Probe{Name: "visit-search", Kind: "landing", URL: server.URL + "/limited"}
	japanPublicPages = []Probe{page, page}
	w.c.Probes = nil
	w.c.Outlets = []Outlet{o}
	w.c.EchoBefore, w.c.EchoAfter = server.URL+"/before", server.URL+"/after"
	task := recoveryTask{Node: w.p.Node, Outlet: o.Name, Family: o.Family, Source: o.Source, Interface: o.Interface, IP: o.ExpectedIP, Incidents: 1}
	var out bytes.Buffer
	if err := w.research(context.Background(), task, "public-activity", &out); err != nil {
		t.Fatal(err)
	}
	var data struct {
		Counts   map[string]int `json:"written_by_category"`
		Requests []struct {
			Code      int
			Status    string
			Challenge bool `json:"challenge_signal"`
		}
	}
	if err := json.Unmarshal(out.Bytes(), &data); err != nil {
		t.Fatal(err)
	}
	if hits.Load() != 1 || data.Counts["public_visit"] != 1 || data.Counts["correction"] != 0 || len(data.Requests) != 3 {
		t.Fatal(out.String())
	}
	item := data.Requests[1]
	if item.Code != 429 || item.Status != "RATE_LIMITED" || !item.Challenge {
		t.Fatal(out.String())
	}
}

func TestNativeResearchHTTPCountsAndIdentity(t *testing.T) {
	w, o, _ := replayTask(t)
	var hits atomic.Int32
	var changed atomic.Bool
	srv := httptest.NewServer(http.HandlerFunc(func(out http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		switch r.URL.Path {
		case "/before":
			if changed.Load() {
				fmt.Fprint(out, "8.8.8.8")
			} else {
				fmt.Fprint(out, "1.1.1.1")
			}
		case "/after":
			fmt.Fprint(out, "ip=1.1.1.1\nwarp=off\n")
		default:
			out.WriteHeader(429)
			fmt.Fprint(out, "Our systems have detected unusual traffic")
		}
	}))
	defer srv.Close()
	w.c.Outlets = []Outlet{o}
	w.c.EchoBefore = srv.URL + "/before"
	w.c.EchoAfter = srv.URL + "/after"
	w.c.Probes = []Probe{{Name: "music", URL: srv.URL + "/music", Kind: "youtube-music"}}
	task := recoveryTask{Node: w.p.Node, Outlet: o.Name, Family: o.Family, Source: o.Source, Interface: o.Interface, IP: o.ExpectedIP, Incidents: 1}
	for _, match := range []bool{true, false} {
		changed.Store(!match)
		hits.Store(0)
		var out bytes.Buffer
		if err := w.research(context.Background(), task, "", &out); err != nil {
			t.Fatal(err)
		}
		var data struct {
			Verified bool
			Requests []struct {
				Written   bool
				Code      int
				Challenge bool `json:"challenge_signal"`
			}
		}
		if err := json.Unmarshal(out.Bytes(), &data); err != nil {
			t.Fatal(err)
		}
		if hits.Load() != int32(len(data.Requests)) || data.Verified != match {
			t.Fatalf("responses=%d verified=%v %s", hits.Load(), data.Verified, out.String())
		}
		for _, q := range data.Requests {
			if !q.Written {
				t.Fatal("missing written request")
			}
		}
		if match && (hits.Load() != 3 || data.Requests[1].Code != 429 || !data.Requests[1].Challenge) {
			t.Fatal(out.String())
		}
		if !match && hits.Load() != 1 {
			t.Fatal("business request after identity loss")
		}
	}
}
