package main

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"
)

// Domains maps a CONNECT hostname (or *.suffix) to its pool operation.
// The operation selects a session group. It does not certify the requested website.
type ClientPolicy struct {
	Socket, PasswordFile string
	Domains              map[string]string
	FixedPrimary         bool
	NativeOutlets        []string `json:",omitempty"`
}
type verifiedPath struct {
	Outlet, IP string
	Until      time.Time
}

func (g *sandboxGateway) validateClient() error {
	c := g.runner.c.Sandbox.Client
	if c == nil {
		return nil
	}
	if g.pool == nil || g.pool.policy.Mode != "strict" || !filepath.IsAbs(c.Socket) || !filepath.IsAbs(c.PasswordFile) || len(c.Domains) == 0 {
		return errors.New("client needs strict pool, absolute socket and password file, and domains")
	}
	seen := map[int]bool{}
	for _, name := range c.NativeOutlets {
		o := g.outlets[name]
		ip, err := netip.ParseAddr(o.Source)
		if o.Role != "native" || o.Kind != "direct" || o.Interface == "" || err != nil ||
			family(ip) != o.Family || o.Proxy != "" || o.ProxyEnv != "" || o.ProxySocket != "" || o.ProxyPasswordFile != "" || seen[o.Family] {
			return fmt.Errorf("native client outlet %q needs a unique family and a bound direct path", name)
		}
		seen[o.Family] = true
	}
	for pattern, op := range c.Domains {
		if pattern == "geosite:google" {
			if googleListError != nil {
				return googleListError
			}
			if g.probes[op].Name == "" || op == "@native" {
				return errors.New("geosite:google needs a managed operation")
			}
			continue
		}
		host := strings.TrimPrefix(pattern, "*.")
		nativeException := op == "@native" && pattern == host && len(c.NativeOutlets) > 0
		if !validDomain(host) || pattern != strings.ToLower(pattern) || (!nativeException && (op == "@native" || g.probes[op].Name == "")) {
			return fmt.Errorf("invalid client domain or session operation: %q", pattern)
		}
	}
	return nil
}
func validDomain(host string) bool {
	if net.ParseIP(host) != nil || !strings.Contains(host, ".") || len(host) > 253 {
		return false
	}
	for _, part := range strings.Split(host, ".") {
		if len(part) == 0 || len(part) > 63 || part[0] == '-' || part[len(part)-1] == '-' {
			return false
		}
		for _, r := range part {
			if !(r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || r == '-') {
				return false
			}
		}
	}
	return true
}
func (c ClientPolicy) operation(host string) string {
	if op := c.Domains[host]; op != "" {
		if op == "@native" {
			return ""
		}
		return op
	}
	for i, ch := range host {
		if ch == '.' {
			if op := c.Domains["*"+host[i:]]; op != "" {
				return op
			}
		}
	}
	if op := c.Domains["geosite:google"]; op != "" && googleList.matches(host) {
		return op
	}
	return ""
}
func (g *sandboxGateway) clientObservation(group []string, s Sample, committed bool) {
	if g.runner.c.Sandbox.Client == nil {
		return
	}
	ok := g.pool.accepts(s, group)
	now := time.Now()
	g.mu.Lock()
	defer g.mu.Unlock()
	for _, op := range group {
		old := g.clientPaths[op]
		if ok {
			g.clientPaths[op] = verifiedPath{s.Outlet, s.IP, now.Add(time.Duration(3*g.runner.c.IntervalSeconds+g.runner.c.TimeoutSeconds*(len(g.runner.c.Probes)+4)*len(g.outlets)) * time.Second)}
			continue
		}
		cc, why, _ := g.pool.country(s, op)
		if committed || old.Outlet != s.Outlet || s.IP != "" && old.IP != s.IP || g.pool.violation(cc, why) || slices.Contains(s.FailedOperations, op) || s.Identity == "MISMATCH" {
			delete(g.clientPaths, op)
		}
	}
}
func (g *sandboxGateway) acquire(op string) (Outlet, func(), bool) {
	g.mu.RLock()
	defer g.mu.RUnlock()
	v, ok := g.clientPaths[op]
	if !ok || g.selected[op] != v.Outlet || time.Now().After(v.Until) {
		return Outlet{}, nil, false
	}
	release := func() {}
	if res := g.pool.resource; res != nil && res.out.Name == v.Outlet {
		res.readers.Add(1)
		release = func() { res.readers.Add(-1) }
	}
	return g.outlets[v.Outlet], release, true
}

// dialIP always receives a numeric public target, including for DNS bootstrap.
func (r route) dialIP(ctx context.Context, ip netip.Addr, port string) (net.Conn, error) {
	ip = ip.Unmap()
	if !publicReflection(ip) || family(ip) != r.out.Family {
		return nil, errors.New("destination outside selected public address family")
	}
	dst := net.JoinHostPort(ip.String(), port)
	d, err := r.dialer()
	if err != nil {
		return nil, err
	}
	p, err := r.proxyURL()
	if err != nil {
		return nil, err
	}
	if p == nil {
		if r.out.Kind != "direct" || r.out.Source == "" || r.out.Interface == "" {
			return nil, errors.New("missing bound direct path")
		}
		return d.DialContext(ctx, fmt.Sprintf("tcp%d", r.out.Family), dst)
	}
	network, peer := "tcp", withPort(p, "1080")
	if p.Scheme == "http" {
		peer = withPort(p, "80")
	}
	if r.out.ProxySocket != "" {
		network, peer = "unix", r.out.ProxySocket
	} else if net.ParseIP(p.Hostname()) == nil {
		return nil, errors.New("client proxy bootstrap must be numeric or a Unix socket")
	}
	conn, err := d.DialContext(ctx, network, peer)
	if err != nil {
		return nil, err
	}
	if end, ok := ctx.Deadline(); ok {
		conn.SetDeadline(end)
	}
	stop := context.AfterFunc(ctx, func() { conn.Close() })
	err = connectProxy(ctx, conn, p, dst)
	stop()
	if err != nil {
		conn.Close()
		return nil, err
	}
	conn.SetDeadline(time.Time{})
	return conn, nil
}
func (r route) clientIPs(ctx context.Context, host string) ([]netip.Addr, error) {
	bootstrap := "1.1.1.1"
	kind := "A"
	rr := 1
	if r.out.Family == 6 {
		bootstrap = "2606:4700:4700::1111"
		kind = "AAAA"
		rr = 28
	}
	tr := &http.Transport{DisableKeepAlives: true, DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
		return r.dialIP(ctx, netip.MustParseAddr(bootstrap), "443")
	}}
	defer tr.CloseIdleConnections()
	req, _ := http.NewRequestWithContext(ctx, "GET", "https://cloudflare-dns.com/dns-query?name="+url.QueryEscape(host)+"&type="+kind, nil)
	req.Header.Set("Accept", "application/dns-json")
	// RoundTrip never follows redirects. TLS authenticates the configured resolver.
	resp, err := tr.RoundTrip(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return nil, fmt.Errorf("selected-path DNS HTTP %d", resp.StatusCode)
	}
	var data struct {
		Status int
		Answer []struct {
			Type int
			Data string
		}
	}
	if err = json.NewDecoder(io.LimitReader(resp.Body, 65536)).Decode(&data); err != nil || data.Status != 0 {
		return nil, errors.New("selected-path DNS failed")
	}
	var ips []netip.Addr
	for _, rec := range data.Answer {
		if rec.Type == rr {
			ip, e := netip.ParseAddr(rec.Data)
			if e == nil && family(ip) == r.out.Family && publicReflection(ip) {
				ips = append(ips, ip)
			}
		}
	}
	if len(ips) == 0 {
		return nil, errors.New("no public address in selected family")
	}
	return ips, nil
}
func (r route) clientDial(ctx context.Context, host string) (net.Conn, error) {
	ips, err := r.clientIPs(ctx, host)
	if err != nil {
		return nil, err
	}
	for _, ip := range ips {
		var conn net.Conn
		conn, err = r.dialIP(ctx, ip, "443")
		if err == nil {
			return conn, nil
		}
	}
	return nil, err
}

// Each configured native family resolves and dials using its own source and interface.
func (g *sandboxGateway) dialNative(ctx context.Context, names []string, host string) (net.Conn, Outlet, error) {
	end, _ := ctx.Deadline()
	var failures []error
	for i, name := range names {
		o := g.outlets[name]
		attempt, cancel := context.WithTimeout(ctx, time.Until(end)/time.Duration(len(names)-i))
		up, err := g.runner.routeFor(o).clientDial(attempt, host)
		cancel()
		if err == nil {
			return up, o, nil
		}
		failures = append(failures, fmt.Errorf("%s: %w", name, err))
		if ctx.Err() != nil {
			break
		}
	}
	return nil, Outlet{}, errors.Join(failures...)
}
func (g *sandboxGateway) listenClient(parent context.Context) (func(), error) {
	cfg := g.runner.c.Sandbox.Client
	dir, err := os.Stat(filepath.Dir(cfg.Socket))
	if err != nil || !dir.IsDir() || dir.Mode().Perm()&0077 != 0 {
		return nil, errors.New("client socket needs private parent directory")
	}
	st, err := os.Lstat(cfg.PasswordFile)
	if err != nil || !st.Mode().IsRegular() || st.Mode().Perm()&0077 != 0 {
		return nil, errors.New("client password needs a private regular file")
	}
	raw, err := os.ReadFile(cfg.PasswordFile)
	if err != nil {
		return nil, err
	}
	pass := strings.TrimSpace(string(raw))
	if len(pass) < 16 {
		return nil, errors.New("client password too short")
	}
	expected := sha256.Sum256([]byte("Basic " + base64.StdEncoding.EncodeToString([]byte("geo:"+pass))))
	l, err := net.Listen("unix", cfg.Socket)
	if err != nil {
		return nil, err
	}
	if err = os.Chmod(cfg.Socket, 0600); err != nil {
		l.Close()
		return nil, err
	}
	ctx, cancel := context.WithCancel(parent)
	handler := func(w http.ResponseWriter, req *http.Request) {
		actual := sha256.Sum256([]byte(req.Header.Get("Proxy-Authorization")))
		if subtle.ConstantTimeCompare(actual[:], expected[:]) != 1 {
			w.Header().Set("Proxy-Authenticate", `Basic realm="GeoShield"`)
			http.Error(w, "authentication required", 407)
			return
		}
		if req.Method != "CONNECT" {
			http.Error(w, "HTTPS CONNECT only", 405)
			return
		}
		host, port, e := net.SplitHostPort(req.RequestURI)
		host = strings.ToLower(strings.TrimSuffix(host, "."))
		op := cfg.operation(host)
		if e != nil || port != "443" || !validDomain(host) || (op == "" && len(cfg.NativeOutlets) == 0) {
			http.Error(w, "destination outside configured profile", 403)
			return
		}
		var up net.Conn
		var o Outlet
		setup, done := context.WithTimeout(req.Context(), g.runner.c.timeout())
		if op == "" {
			up, o, e = g.dialNative(setup, cfg.NativeOutlets, host)
		} else {
			var release func()
			var ok bool
			o, release, ok = g.acquire(op)
			if !ok {
				done()
				http.Error(w, "no verified outlet for session group", 503)
				return
			}
			defer release()
			up, e = g.runner.routeFor(o).clientDial(setup, host)
			if req.Context().Err() == nil {
				g.clientResult(op, o.Name, e != nil)
			}
		}
		done()
		if e != nil {
			http.Error(w, "selected outlet connection failed", 502)
			return
		}
		defer up.Close()
		down, buf, e := w.(http.Hijacker).Hijack()
		if e != nil {
			return
		}
		defer down.Close()
		stop := context.AfterFunc(ctx, func() { up.Close(); down.Close() })
		defer stop()
		if _, e = buf.WriteString("HTTP/1.1 200 Connection Established\r\nX-GeoShield-Outlet: " + o.Name + "\r\n\r\n"); e != nil || buf.Flush() != nil {
			return
		}
		var wg sync.WaitGroup
		wg.Add(1)
		go func() {
			defer wg.Done()
			io.Copy(up, buf.Reader)
			if cw, ok := up.(interface{ CloseWrite() error }); ok {
				cw.CloseWrite()
			}
		}()
		io.Copy(down, up)
		down.Close()
		up.Close()
		wg.Wait()
	}
	srv := &http.Server{Handler: http.HandlerFunc(handler), ReadHeaderTimeout: 8 * time.Second, BaseContext: func(net.Listener) context.Context { return ctx }}
	go srv.Serve(l)
	return func() { cancel(); srv.Close(); l.Close() }, nil
}
