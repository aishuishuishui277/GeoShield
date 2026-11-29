package main

import (
	"bufio"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"golang.org/x/net/proxy"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"strings"
	"syscall"
	"time"
)

type Evidence struct {
	BodyRead                                int64  `json:",omitempty"`
	Level                                   string `json:",omitempty"`
	Fixture                                 bool   `json:",omitempty"`
	Name, Endpoint, Started, Status, Detail string
	Stages                                  map[string]string
	Local, Peer, Destination, Location      string
	Code                                    int
	DurationMS                              int64
	Raw, SHA256                             string
	Truncated                               bool
	Country                                 string
	TargetIP, PathEvidence                  string
}
type route struct {
	out       Outlet
	timeout   time.Duration
	lookup    func(context.Context, string, string) ([]netip.Addr, error)
	tlsConfig *tls.Config
}

func (r route) dialer() (*net.Dialer, error) {
	d := &net.Dialer{}
	if r.out.Source != "" {
		ip, e := netip.ParseAddr(r.out.Source)
		if e != nil {
			return nil, fmt.Errorf("invalid source address")
		}
		d.LocalAddr = &net.TCPAddr{IP: ip.AsSlice(), Zone: ip.Zone()}
	}
	if r.out.Interface != "" {
		d.Control = func(_, _ string, c syscall.RawConn) error {
			var bindErr error
			err := c.Control(func(fd uintptr) {
				bindErr = syscall.SetsockoptString(int(fd), syscall.SOL_SOCKET, syscall.SO_BINDTODEVICE, r.out.Interface)
			})
			if err != nil {
				return err
			}
			return bindErr
		}
	}
	return d, nil
}
func (r route) proxyURL() (*url.URL, error) {
	value := r.out.Proxy
	if r.out.ProxyEnv != "" {
		value = os.Getenv(r.out.ProxyEnv)
		if value == "" {
			return nil, fmt.Errorf("proxy environment value missing")
		}
	}
	if value == "" && r.out.Kind != "socks5" && r.out.Kind != "http" {
		return nil, nil
	}
	u, e := url.Parse(value)
	if e != nil || u.Host == "" || (u.Scheme != "http" && u.Scheme != "socks5") || ((r.out.Kind == "socks5" || r.out.Kind == "http") && r.out.Kind != u.Scheme) {
		return nil, fmt.Errorf("invalid or mismatched proxy URL")
	}
	if r.out.ProxyPasswordFile != "" {
		st, err := os.Lstat(r.out.ProxyPasswordFile)
		if err != nil || !st.Mode().IsRegular() || st.Mode().Perm()&0077 != 0 || u.User == nil {
			return nil, errors.New("proxy password requires a private regular file and username")
		}
		b, err := os.ReadFile(r.out.ProxyPasswordFile)
		if err != nil || len(strings.TrimSpace(string(b))) == 0 {
			return nil, errors.New("proxy password unavailable")
		}
		u.User = url.UserPassword(u.User.Username(), strings.TrimSpace(string(b)))
	}
	return u, nil
}
func withPort(u *url.URL, def string) string {
	port := u.Port()
	if port == "" {
		port = def
	}
	return net.JoinHostPort(u.Hostname(), port)
}

type openConn struct{ net.Conn }

func (c openConn) Dial(_, _ string) (net.Conn, error)                            { return c.Conn, nil }
func (c openConn) DialContext(context.Context, string, string) (net.Conn, error) { return c.Conn, nil }
func connectProxy(ctx context.Context, c net.Conn, p *url.URL, dst string) error {
	if p.Scheme == "socks5" {
		var auth *proxy.Auth
		if p.User != nil {
			pass, _ := p.User.Password()
			auth = &proxy.Auth{User: p.User.Username(), Password: pass}
		}
		d, e := proxy.SOCKS5("tcp", p.Host, auth, openConn{c})
		if e != nil {
			return e
		}
		_, e = d.(proxy.ContextDialer).DialContext(ctx, "tcp", dst)
		return e
	}
	req := &http.Request{Method: "CONNECT", URL: &url.URL{Opaque: dst}, Host: dst, Header: make(http.Header)}
	if p.User != nil {
		pass, _ := p.User.Password()
		req.Header.Set("Proxy-Authorization", "Basic "+base64.StdEncoding.EncodeToString([]byte(p.User.Username()+":"+pass)))
	}
	if err := req.Write(c); err != nil {
		return err
	}
	resp, e := http.ReadResponse(bufio.NewReader(io.LimitReader(c, 128*1024)), req)
	if e != nil {
		return e
	}
	if resp.StatusCode != 200 {
		return fmt.Errorf("proxy CONNECT HTTP %d", resp.StatusCode)
	}
	return nil
}
func (r route) fetch(parent context.Context, p Probe) (ev Evidence) {
	start := time.Now()
	ev = Evidence{Fixture: p.Fixture, Name: p.Name, Started: start.UTC().Format(time.RFC3339Nano), Status: "UNKNOWN", Stages: map[string]string{"dns": "not tested", "tcp": "not tested", "tls": "not tested", "http": "not tested"}}
	defer func() { ev.DurationMS = time.Since(start).Milliseconds() }()
	ctx, cancel := context.WithTimeout(parent, r.timeout)
	defer cancel()
	u, e := url.Parse(p.URL)
	if e != nil || u.Hostname() == "" || u.User != nil || (u.Scheme != "https" && u.Scheme != "http") {
		ev.Detail = "invalid endpoint"
		return
	}
	ev.Endpoint = u.Scheme + "://" + u.Host + u.EscapedPath()
	secret := ""
	if p.SecretEnv != "" {
		secret = os.Getenv(p.SecretEnv)
		if secret == "" {
			ev.Status = "AUTH_REQUIRED"
			ev.Detail = "credential environment value missing"
			return
		}
		if u.Scheme != "https" {
			ev.Detail = "credential probe requires TLS"
			return
		}
	}
	req, e := http.NewRequestWithContext(ctx, p.Method, p.URL, strings.NewReader(p.Body))
	if e != nil {
		ev.Detail = "invalid request"
		return
	}
	req.Header.Set("User-Agent", "GeoShield/1.1.0")
	if p.Kind == "youtube-music" {
		req.Header.Set("User-Agent", "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36")
	}
	req.Header.Set("Accept-Language", "en")
	req.Header.Set("Accept-Encoding", "identity")
	if p.Body != "" {
		req.Header.Set("Content-Type", "application/json")
	}
	if secret != "" {
		req.Header.Set(p.Header, secret)
	}
	px, e := r.proxyURL()
	if e != nil {
		ev.Detail = e.Error()
		return
	}
	d, e := r.dialer()
	if e != nil {
		ev.Detail = e.Error()
		return
	}
	fail := func(stage string, err error) {
		ev.Status = "NETWORK_ERROR"
		ev.Stages[stage] = "failed"
		ev.Detail = stage + ": " + err.Error()
		if secret != "" {
			ev.Detail = strings.ReplaceAll(ev.Detail, secret, "[redacted]")
		}
	}
	familyNet := fmt.Sprintf("ip%d", r.out.Family)
	var addresses []netip.Addr
	if ip, err := netip.ParseAddr(u.Hostname()); err == nil {
		addresses = []netip.Addr{ip.Unmap()}
		ev.Stages["dns"] = "literal"
	} else {
		lookup := r.lookup
		if lookup == nil {
			lookup = net.DefaultResolver.LookupNetIP
		}
		addresses, e = lookup(ctx, familyNet, u.Hostname())
		if e != nil {
			fail("dns", e)
			return
		}
		ev.Stages["dns"] = "ok (system resolver)"
		if r.lookup != nil {
			ev.Stages["dns"] = "ok (configured resolver)"
		}
	}
	port := u.Port()
	if port == "" {
		port = "80"
		if u.Scheme == "https" {
			port = "443"
		}
	}
	var conn net.Conn
	stage := "tcp"
	var last error
	for _, ip := range addresses {
		ip = ip.Unmap()
		if p.Kind == "geofeed" && !publicReflection(ip) {
			continue
		}
		if family(ip) != r.out.Family {
			continue
		}
		dst := net.JoinHostPort(ip.String(), port)
		ev.Destination = dst
		target, network := dst, fmt.Sprintf("tcp%d", r.out.Family)
		if px != nil {
			def := "80"
			if px.Scheme == "socks5" {
				def = "1080"
			}
			target = withPort(px, def)
			network = "tcp"
		}
		if px != nil && r.out.ProxySocket != "" {
			network, target = "unix", r.out.ProxySocket
		}
		stage = "tcp"
		conn, e = d.DialContext(ctx, network, target)
		if e != nil {
			last = e
			var dnsErr *net.DNSError
			if px != nil && errors.As(e, &dnsErr) {
				stage = "proxy_dns"
			}
			continue
		}
		ev.Local = conn.LocalAddr().String()
		ev.Peer = conn.RemoteAddr().String()
		ev.Stages["tcp"] = "ok"
		if dl, ok := ctx.Deadline(); ok {
			conn.SetDeadline(dl)
		}
		if px != nil {
			stage = "proxy"
			cancelConn := conn
			stop := context.AfterFunc(ctx, func() { cancelConn.Close() })
			e = connectProxy(ctx, conn, px, dst)
			stop()
			if e != nil {
				conn.Close()
				conn = nil
				last = e
				continue
			}
			ev.Stages["proxy"] = "ok"
		}
		break
	}
	if conn == nil {
		if last == nil {
			fail("dns", fmt.Errorf("no address for %s", familyNet))
		} else {
			fail(stage, last)
		}
		return
	}
	if dl, ok := ctx.Deadline(); ok {
		conn.SetDeadline(dl)
	}
	rawConn := conn
	defer rawConn.Close()
	stop := context.AfterFunc(ctx, func() { rawConn.Close() })
	defer stop()
	if u.Scheme == "https" {
		cfg := &tls.Config{}
		if r.tlsConfig != nil {
			cfg = r.tlsConfig.Clone()
		}
		cfg.ServerName = u.Hostname()
		tc := tls.Client(conn, cfg)
		if e = tc.HandshakeContext(ctx); e != nil {
			fail("tls", e)
			return
		}
		ev.Stages["tls"] = "ok"
		conn = tc
	} else {
		ev.Stages["tls"] = "not applicable"
	}
	if e = req.Write(conn); e != nil {
		fail("http", e)
		return
	}
	ev.Stages["request_write"] = "complete"
	headerReader := &io.LimitedReader{R: conn, N: 128 * 1024}
	resp, e := http.ReadResponse(bufio.NewReader(headerReader), req)
	if e != nil {
		fail("http", e)
		return
	}
	headerReader.N = 1 << 62
	defer func() { rawConn.Close(); resp.Body.Close() }()
	ev.Code = resp.StatusCode
	ev.Stages["http"] = "ok"
	if loc, e := resp.Location(); e == nil {
		ev.Location = loc.Scheme + "://" + loc.Hostname() + loc.EscapedPath()
	}
	if p.Kind == "variations-country" {
		// Preserve only the country response header. The seed body is binary.
		headers := resp.Header.Values("X-Country")
		ev.Raw = strings.Join(headers, "\n")
		digest := sha256.Sum256([]byte(ev.Raw))
		ev.SHA256 = hex.EncodeToString(digest[:])
		ev.Detail = "Chrome Variations X-Country response header"
		if ev.Code == 200 && u.Scheme == "https" && u.Host == "clientservices.googleapis.com" && u.Path == "/chrome-variations/seed" && len(headers) == 1 {
			cc := strings.ToUpper(strings.TrimSpace(headers[0]))
			if len(cc) == 2 && cc[0] >= 'A' && cc[0] <= 'Z' && cc[1] >= 'A' && cc[1] <= 'Z' {
				ev.Country = cc
				ev.Status = "OBSERVED"
			}
		}
		return
	}
	const limit = 512 * 1024
	body, e := io.ReadAll(io.LimitReader(resp.Body, limit+1))
	ev.BodyRead = int64(len(body))
	if e != nil {
		fail("http", e)
		return
	}
	if len(body) > limit {
		body = body[:limit]
		ev.Truncated = true
	}
	sum := sha256.Sum256(body)
	ev.SHA256 = hex.EncodeToString(sum[:])
	ev.Raw = string(body)
	classify(&ev, p)
	if secret != "" {
		ev.Raw = "[authenticated body omitted]"
	}
	return
}
