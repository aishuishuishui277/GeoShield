package main

import (
	"context"
	"errors"
	"slices"
	"time"
)

// HealthPolicy schedules work in the existing, single-writer pool controller.
type HealthPolicy struct{ BasicSeconds, BusinessSeconds, StandbySeconds, RegionSeconds, RecheckSeconds int }

func (p *HealthPolicy) validate() error {
	for _, x := range []struct {
		v   *int
		def int
	}{{&p.BasicSeconds, 30}, {&p.BusinessSeconds, 90}, {&p.StandbySeconds, 300}, {&p.RegionSeconds, 900}, {&p.RecheckSeconds, 30}} {
		if *x.v == 0 {
			*x.v = x.def
		}
		if *x.v < 1 {
			return errors.New("health intervals must be positive")
		}
	}
	return nil
}

type clientFailures struct {
	outlet string
	count  int
	first  time.Time
}

func (g *sandboxGateway) clientResult(op, out string, failed bool) {
	if g.clientWake == nil {
		return
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.selected[op] != out {
		return
	}
	v := g.badClients[op]
	if !failed {
		delete(g.badClients, op)
		return
	}
	if v.outlet != out || time.Since(v.first) > time.Duration(g.runner.c.Sandbox.Health.BusinessSeconds)*time.Second {
		v = clientFailures{outlet: out, first: time.Now()}
	}
	v.count++
	g.badClients[op] = v
	if v.count == 2 {
		select {
		case g.clientWake <- out:
		default:
		}
	}
}

type healthLoop struct {
	confirm                                                      time.Time
	standbyCursor                                                int
	nextBasic, nextBusiness, nextStandby, nextRegion, nextReview time.Time
	streak                                                       map[string]int
}

func after(now time.Time, s int) time.Time { return now.Add(time.Duration(s) * time.Second) }
func newHealthLoop(p HealthPolicy) *healthLoop {
	n := time.Now()
	return &healthLoop{nextBasic: after(n, p.BasicSeconds), nextBusiness: after(n, p.BusinessSeconds), nextStandby: after(n, p.StandbySeconds), nextRegion: after(n, p.RegionSeconds), streak: map[string]int{}}
}

type healthEvent struct {
	Tier, Outlet, Result string
	Requests             int
	At                   time.Time
}

func (g *sandboxGateway) stillFailing(name string) bool {
	g.mu.RLock()
	defer g.mu.RUnlock()
	for op, v := range g.badClients {
		if g.selected[op] == name && v.outlet == name && v.count >= 2 {
			return true
		}
	}
	return false
}
func (g *sandboxGateway) activeOps() map[string][]string {
	m := map[string][]string{}
	for _, op := range g.runner.c.Sandbox.Operations {
		n := g.active(op)
		m[n] = append(m[n], op)
	}
	return m
}
func (g *sandboxGateway) quick(ctx context.Context, name string, ops []string, basic bool) (status string, count int) {
	r := g.runner.routeFor(g.outlets[name])
	if basic {
		ev := r.fetch(ctx, Probe{Name: "quick echo", URL: g.runner.c.EchoAfter, Kind: "echo"})
		ip, ok := echoIP(ev)
		if !ok || family(ip) != r.out.Family {
			return "FAILED", 1
		}
		g.mu.RLock()
		last := g.clientPaths[ops[0]]
		g.mu.RUnlock()
		if last.Outlet == name && last.IP != "" && ip.String() != last.IP {
			g.mu.Lock()
			for _, op := range ops {
				if v := g.clientPaths[op]; v.Outlet == name && v.IP != "" && v.IP != ip.String() {
					delete(g.clientPaths, op)
				}
			}
			g.mu.Unlock()
			return "IDENTITY_CHANGED", 1
		}
		return "OK", 1
	}
	status = "OK"
	for _, op := range ops {
		p := g.probes[op]
		e := r.fetch(ctx, p)
		count++
		if slices.Contains([]string{"NETWORK_ERROR", "SERVICE_ERROR", "REGION_RESTRICTED", "HTTP_ERROR", "RATE_LIMITED"}, e.Status) {
			return "FAILED", count
		}
		if e.Status != "AVAILABLE" {
			status = "UNKNOWN"
		}
	}
	return
}

// next returns only to request a normal full observation; tier results never publish an outlet.
func (h *healthLoop) next(ctx context.Context, g *sandboxGateway, emit func(healthEvent) error) (string, error) {
	p := g.runner.c.Sandbox.Health
	if h.nextReview.Before(time.Now()) {
		h.nextReview = after(time.Now(), p.RecheckSeconds)
	}
	pending := ""
	for {
		next := h.nextBasic
		if pending != "" && h.nextReview.Before(next) {
			next = h.nextReview
		}
		for _, t := range []time.Time{h.nextBusiness, h.nextStandby, h.nextRegion, h.confirm} {
			if !t.IsZero() && t.Before(next) {
				next = t
			}
		}
		timer := time.NewTimer(time.Until(next))
		hint := ""
		select {
		case <-ctx.Done():
			timer.Stop()
			return "", ctx.Err()
		case hint = <-g.clientWake:
			timer.Stop()
		case <-timer.C:
		}
		now := time.Now()
		active := g.activeOps()
		if !h.confirm.IsZero() && !now.Before(h.confirm) {
			h.confirm = time.Time{}
			return "confirm_startup_failure", nil
		}
		if !now.Before(h.nextRegion) {
			h.nextRegion = after(now, p.RegionSeconds)
			h.nextStandby = after(now, p.StandbySeconds)
			return "scheduled_region", nil
		}
		if hint != "" {
			pending = hint
		}
		if pending != "" && !now.Before(h.nextReview) {
			name := pending
			pending = ""
			if _, ok := active[name]; ok && g.stillFailing(name) {
				h.nextReview = after(now, p.RecheckSeconds)
				return "repeated_client_dial_failure", nil
			}
		}
		review := false
		for _, basic := range []bool{true, false} {
			due := h.nextBusiness
			tier := "active_business"
			if basic {
				due = h.nextBasic
				tier = "active_basic"
			}
			if now.Before(due) {
				continue
			}
			for name, ops := range active {
				status, count := g.quick(ctx, name, ops, basic)
				if err := emit(healthEvent{tier, name, status, count, time.Now().UTC()}); err != nil {
					return "", err
				}
				key := name + "/" + tier
				if status == "FAILED" || status == "IDENTITY_CHANGED" {
					h.streak[key]++
					if h.streak[key] >= 2 || status == "IDENTITY_CHANGED" {
						review = true
					}
				} else {
					h.streak[key] = 0
				}
			}
			if basic {
				h.nextBasic = after(time.Now(), p.BasicSeconds)
			} else {
				h.nextBusiness = after(time.Now(), p.BusinessSeconds)
			}
		}
		if review && !time.Now().Before(h.nextReview) {
			h.nextReview = after(time.Now(), p.RecheckSeconds)
			return "active_health_recheck", nil
		}
		if !now.Before(h.nextStandby) {
			var standby []Outlet
			for _, o := range g.pool.cycleRunner().c.Outlets {
				if _, isActive := active[o.Name]; !isActive && !o.Disabled {
					standby = append(standby, o)
				}
			}
			spacing := p.StandbySeconds
			if len(standby) > 0 {
				o := standby[h.standbyCursor%len(standby)]
				h.standbyCursor = (h.standbyCursor + 1) % len(standby)
				ops := g.runner.c.Sandbox.Operations
				check, stop := context.WithTimeout(ctx, time.Duration(p.BasicSeconds)*time.Second)
				s := g.pool.measure(check, o.Name, ops)
				stop()
				result := "NOT_VERIFIED"
				if g.pool.accepts(s, ops) {
					result = "VERIFIED"
				}
				if err := emit(healthEvent{"standby", o.Name, result, len(s.Evidence), time.Now().UTC()}); err != nil {
					return "", err
				}
				spacing = max(1, p.StandbySeconds/len(standby))
			}
			h.nextStandby = after(time.Now(), spacing)
		}
	}
}
