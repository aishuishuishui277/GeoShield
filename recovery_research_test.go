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
