package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"sync/atomic"
	"time"
)

// One optional, privately owned standby process, separate from the current WARP helper.
type SparePolicy struct {
	Adapter, IdentityDirectory                    string
	Family, Attempts, CooldownSeconds, MinStandby int
}
type spareProcess struct {
	readers atomic.Int64
	spec    SparePolicy
	out     Outlet
	dir     string
	cmd     *exec.Cmd
	done    chan error
}

func (m *poolManager) configureSpare() error {
	p := *m.policy.Spare
	if p.Attempts == 0 {
		p.Attempts = 1
	}
	if p.CooldownSeconds == 0 {
		p.CooldownSeconds = 1800
	}
	if p.MinStandby == 0 {
		p.MinStandby = 1
	}
	if !(p.Family == 4 || p.Family == 6) || p.Attempts < 1 || p.Attempts > 3 || p.CooldownSeconds < 1 || p.MinStandby < 1 || p.MinStandby > 3 || !filepath.IsAbs(p.Adapter) || !filepath.IsAbs(p.IdentityDirectory) {
		return errors.New("invalid spare family, paths or maintenance bounds")
	}
	name := "managed-warp" + strconv.Itoa(p.Family)
	if _, ok := m.g.outlets[name]; ok {
		return errors.New("reserved spare name already configured")
	}
	m.resource = &spareProcess{spec: p, out: Outlet{Name: name, Family: p.Family, Country: m.policy.Target, Role: "candidate", Kind: "warp", ProxyEnv: "GEOSHIELD_PRIVATE_SPARE_PROXY"}}
	m.g.outlets[name] = m.resource.out
	return nil
}
func (m *poolManager) cycleRunner() runner {
	r := m.g.runner
	if m.resource != nil && m.resource.cmd != nil {
		r.c.Outlets = append(append([]Outlet(nil), r.c.Outlets...), m.resource.out)
	}
	return r
}
func (s *spareProcess) stop() {
	if s.cmd != nil {
		_ = s.cmd.Process.Signal(os.Interrupt)
		select {
		case <-s.done:
		case <-time.After(3 * time.Second):
			_ = s.cmd.Process.Kill()
			<-s.done
		}
		s.cmd = nil
	}
	if s.dir != "" {
		for _, n := range []string{"warp-proxy.json", "warp-identity.json", "usque"} {
			os.Remove(filepath.Join(s.dir, n))
		}
		os.Remove(s.dir)
		s.dir = ""
	}
	os.Unsetenv(s.out.ProxyEnv)
}
func (m *poolManager) close() {
	if m.resource != nil {
		m.resource.stop()
	}
}
func (s *spareProcess) start(ctx context.Context) error {
	var err error
	s.dir, err = os.MkdirTemp(s.spec.IdentityDirectory, "gs-spare-")
	if err != nil {
		return err
	}
	for _, n := range []string{"usque", "warp-identity.json"} {
		orig := filepath.Join(s.spec.IdentityDirectory, n)
		if _, err = os.Stat(orig); err != nil {
			return err
		}
		if err = os.Symlink(orig, filepath.Join(s.dir, n)); err != nil {
			return err
		}
	}
	cmd := exec.CommandContext(ctx, "python3", s.spec.Adapter, "run")
	cmd.Dir = s.dir
	if err = cmd.Start(); err != nil {
		return err
	}
	s.cmd = cmd
	s.done = make(chan error, 1)
	go func() { s.done <- cmd.Wait() }()
	timer := time.NewTimer(12 * time.Second)
	defer timer.Stop()
	tick := time.NewTicker(180 * time.Millisecond)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-timer.C:
			return errors.New("private WARP listener startup timed out")
		case e := <-s.done:
			s.cmd = nil
			return fmt.Errorf("private WARP process exited: %v", e)
		case <-tick.C:
			b, e := os.ReadFile(filepath.Join(s.dir, "warp-proxy.json"))
			if e != nil {
				continue
			}
			var info struct{ URL string }
			if json.Unmarshal(b, &info) != nil {
				continue
			}
			u, e := url.Parse(info.URL)
			if e != nil || u.Hostname() != "127.0.0.1" || u.Scheme != "http" {
				continue
			}
			c, e := net.DialTimeout("tcp", u.Host, 200*time.Millisecond)
			if e != nil {
				continue
			}
			c.Close()
			return os.Setenv(s.out.ProxyEnv, info.URL)
		}
	}
}
func (m *poolManager) maintain(ctx context.Context, samples map[string]Sample, emit func(any) error) error {
	r := m.resource
	if r == nil {
		return nil
	}
	now := time.Now().UTC()
	for _, op := range m.g.runner.c.Sandbox.Operations {
		if m.g.active(op) == r.out.Name {
			return nil
		}
	}
	var need []string
	for _, group := range m.groups {
		ips := map[string]bool{}
		warpIssue := false
		for n, s := range samples {
			if s.Kind == "warp" && s.Family == r.spec.Family && n != r.out.Name && !m.accepts(s, group) {
				warpIssue = true
			}
			ready := true
			for _, op := range group {
				h := m.state.Health[n][op]
				if h != nil && now.Before(h.CooldownUntil) {
					ready = false
				}
				if s.Role == "candidate" && !slices.Contains(s.Recommended, op) {
					ready = false
				}
			}
			if ready && n != m.g.active(group[0]) && m.accepts(s, group) && s.IP != samples[m.g.active(group[0])].IP {
				ips[s.IP] = true
			}
		}
		if warpIssue && len(ips) < r.spec.MinStandby {
			need = group
			break
		}
	}
	if need == nil || now.Before(m.state.RetryAfter) {
		return nil
	}
	if r.cmd != nil {
		if r.readers.Load() != 0 {
			return nil
		}
		cur := samples[r.out.Name]
		for _, group := range m.groups {
			if m.accepts(cur, group) {
				return nil
			}
		}
		r.stop()
	}
	for attempt := 1; attempt <= r.spec.Attempts; attempt++ {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		m.add(now, "maintenance/attempts", 1)
		reason := ""
		ip := ""
		connected := false
		unique := false
		if err := r.start(ctx); err != nil {
			reason = err.Error()
		} else {
			c := m.g.runner.c
			c.Metadata = false
			s := observe(ctx, c, r.out, m.g.runner.routeFor(r.out))
			ip = s.IP
			if c2 := m.g.runner.c; c2.Metadata && m.policy.MaintenanceOutlet != "" && s.IP != "" {
				s.Metadata = registry(ctx, c2, m.g.runner.routeFor(m.g.outlets[m.policy.MaintenanceOutlet]), s.IP)
			}
			connected = s.Identity == "VERIFIED"
			unique = connected
			for n, old := range samples {
				if n != r.out.Name && old.IP == ip && old.Identity == "VERIFIED" {
					unique = false
				}
			}
			if !connected {
				reason = s.Reason + " " + operationEvidence(s, need[0]).Detail
			} else if !unique {
				reason = "duplicate verified public address"
			} else if !m.accepts(s, need) {
				cc, why, _ := m.country(s, need[0])
				reason = "business/country: " + operationEvidence(s, need[0]).Status + " " + cc + " " + why
			}
			for _, op := range m.g.runner.c.Sandbox.Operations {
				m.record(s, op, now)
			}
			if err := persist(m.g.runner.db, &s, c); err != nil {
				return err
			}
		}
		if connected {
			m.add(now, "maintenance/verified_connections", 1)
		} else {
			m.add(now, "maintenance/failed_connections", 1)
		}
		if unique {
			m.add(now, "maintenance/distinct_from_current_pool", 1)
			day := m.state.Periods[now.Format("2006-01-02")]
			if day.NewAddresses == nil {
				day.NewAddresses = map[string]bool{}
			}
			day.NewAddresses[ip] = true
		}
		if reason == "" {
			reason = "verified standby admitted"
			m.state.MaintenanceFailures = 0
			m.state.RetryAfter = time.Time{}
		}
		m.state.LastMaintenance = reason
		if err := emit(map[string]any{"maintenance_attempt": attempt, "at": time.Now().UTC(), "outlet": r.out.Name, "ip": ip, "verified": connected, "distinct_from_pool": unique, "result": reason}); err != nil {
			return err
		}
		if reason == "verified standby admitted" {
			return nil
		}
		for _, h := range m.state.Health[r.out.Name] {
			h.State = "UNAVAILABLE"
			h.Reason = reason
		}
		r.stop()
	}
	m.state.MaintenanceFailures++
	exponent := min(m.state.MaintenanceFailures-1, 4)
	m.state.RetryAfter = time.Now().UTC().Add(time.Second * time.Duration(r.spec.CooldownSeconds) * time.Duration(1<<exponent))
	return nil
}
