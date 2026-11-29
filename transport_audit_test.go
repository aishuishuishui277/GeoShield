package main

import (
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"testing"
	"time"
)

func TestEchoStatusAndResolverLabels(t *testing.T) {
	for _, code := range []int{404, 500} {
		s := Sample{Kind: "warp", Family: 4}
		e := Evidence{Code: code, Raw: "ip=203.0.113.8\nwarp=plus"}
		s.identity(e, e)
		eq(t, s.Identity, "UNKNOWN")
	}
	r := route{out: Outlet{Family: 4, Kind: "http", Proxy: "http://bad..name.invalid:80"}, timeout: time.Second}
	e := r.fetch(context.Background(), Probe{URL: "http://127.0.0.1:80"})
	t.Log(e.Detail, e.Stages)
	eq(t, e.Stages["proxy_dns"], "failed")
}
func TestInjectedResolverLabel(t *testing.T) {
	r := route{out: Outlet{Family: 4}, timeout: time.Second, lookup: func(context.Context, string, string) ([]netip.Addr, error) {
		return []netip.Addr{netip.MustParseAddr("127.0.0.1")}, nil
	}}
	e := r.fetch(context.Background(), Probe{URL: "http://fixture.invalid:0"})
	eq(t, e.Stages["dns"], "ok (configured resolver)")
}
func TestCancelStalledConnect(t *testing.T) {
	started := make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) { close(started); <-req.Context().Done() }))
	defer srv.Close()
	r := route{out: Outlet{Family: 4, Kind: "http", Proxy: srv.URL}, timeout: 10 * time.Second}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan Evidence, 1)
	go func() { done <- r.fetch(ctx, Probe{URL: "https://192.0.2.1"}) }()
	select {
	case <-started:
	case <-time.After(time.Second):
		t.Fatal("CONNECT not started")
	}
	cancel()
	select {
	case e := <-done:
		eq(t, e.Status, "NETWORK_ERROR")
	case <-time.After(time.Second):
		t.Fatal("cancel stalled")
	}
}
func TestRealDestinationSplit(t *testing.T) {
	// Two real origin servers return the peer address they see. A local HTTP proxy
	// deliberately binds different loopback source addresses per destination.
	origin := func() *httptest.Server {
		return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			h, _, _ := net.SplitHostPort(r.RemoteAddr)
			fmt.Fprint(w, h)
		}))
	}
	a, b := origin(), origin()
	defer a.Close()
	defer b.Close()
	p := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		source := "127.0.0.2"
		if r.Host == b.Listener.Addr().String() {
			source = "127.0.0.3"
		}
		d := net.Dialer{LocalAddr: &net.TCPAddr{IP: net.ParseIP(source)}}
		up, err := d.Dial("tcp", r.Host)
		if err != nil {
			return
		}
		defer up.Close()
		c, rw, err := w.(http.Hijacker).Hijack()
		if err != nil {
			return
		}
		defer c.Close()
		fmt.Fprint(rw, "HTTP/1.1 200 OK\r\n\r\n")
		rw.Flush()
		go io.Copy(up, c)
		io.Copy(c, up)
	}))
	defer p.Close()
	r := route{out: Outlet{Kind: "http", Proxy: p.URL, Family: 4}, timeout: time.Second}
	x := r.fetch(context.Background(), Probe{URL: a.URL})
	y := r.fetch(context.Background(), Probe{URL: b.URL})
	eq(t, x.Raw, "127.0.0.2")
	eq(t, y.Raw, "127.0.0.3")
}
