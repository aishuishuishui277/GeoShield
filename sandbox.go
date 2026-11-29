package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"time"
)

type SandboxPolicy struct {
	Health     *HealthPolicy `json:",omitempty"`
	Client     *ClientPolicy `json:",omitempty"`
	Pool       *PoolPolicy   `json:",omitempty"`
	Primary    string
	Operations []string
}

type sandboxGateway struct {
	clientWake  chan string
	badClients  map[string]clientFailures
	clientPaths map[string]verifiedPath
	runner      runner
	probes      map[string]Probe
	outlets     map[string]Outlet
	mu          sync.RWMutex
	selected    map[string]string
	// Controller-owned last verified address for an active path that goes offline.
	lastIP map[string]string
	pool   *poolManager
	client *http.Client
}

func newGateway(r runner) (*sandboxGateway, error) {
	p := r.c.Sandbox
	if p == nil || len(p.Operations) == 0 {
		return nil, errors.New("set Sandbox.Primary and Sandbox.Operations")
	}
	g := &sandboxGateway{clientPaths: map[string]verifiedPath{}, runner: r, probes: map[string]Probe{}, outlets: map[string]Outlet{}, selected: map[string]string{}, lastIP: map[string]string{}}
	for _, o := range r.c.Outlets {
		if !o.Disabled {
			g.outlets[o.Name] = o
		}
	}
	if g.outlets[p.Primary].Role != "native" {
		return nil, errors.New("sandbox primary must be an enabled native outlet")
	}
	for _, name := range p.Operations {
		if _, exists := g.probes[name]; exists {
			return nil, fmt.Errorf("duplicate managed operation %q", name)
		}
		for _, op := range r.c.Probes {
			if op.Name != name {
				continue
			}
			if op.Fixture || (op.Method != "" && op.Method != "GET") {
				return nil, fmt.Errorf("sandbox operation %q must be a non-fixture read", name)
			}
			g.probes[name] = op
		}
		if _, ok := g.probes[name]; !ok {
			return nil, fmt.Errorf("unknown managed operation %q", name)
		}
		g.selected[name] = p.Primary
	}
	if p.Pool != nil {
		var err error
		g.pool, err = newPool(g, *p.Pool)
		if err != nil {
			return nil, err
		}
	}
	if err := g.validateClient(); err != nil {
		return nil, err
	}
	if p.Health != nil {
		if g.pool == nil || p.Client == nil {
			return nil, errors.New("tiered health requires the managed client pool")
		}
		if e := p.Health.validate(); e != nil {
			return nil, e
		}
		g.clientWake = make(chan string, 1)
		g.badClients = map[string]clientFailures{}
	}
	return g, nil
}

func (g *sandboxGateway) active(name string) string {
	g.mu.RLock()
	defer g.mu.RUnlock()
	return g.selected[name]
}

func (g *sandboxGateway) set(name, outlet string) {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.selected[name] = outlet
}

// This socket is a transaction endpoint, not a general-purpose proxy.
// Each request dials its selected outlet afresh, including both boundary echoes.
func (g *sandboxGateway) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	if r.Method == "GET" && r.URL.Path == "/status" {
		g.mu.RLock()
		defer g.mu.RUnlock()
		_ = json.NewEncoder(w).Encode(g.selected)
		return
	}
	name := r.URL.Query().Get("operation")
	op, ok := g.probes[name]
	if r.Method != "POST" || r.URL.Path != "/run" || !ok {
		http.Error(w, "unknown sandbox request", http.StatusBadRequest)
		return
	}
	g.mu.RLock()
	active := g.selected[name]
	if g.pool != nil && g.pool.resource != nil && active == g.pool.resource.out.Name {
		g.pool.resource.readers.Add(1)
		defer g.pool.resource.readers.Add(-1)
	}
	g.mu.RUnlock()
	s := g.request(r.Context(), active, op)
	_ = json.NewEncoder(w).Encode(s)
}

func (g *sandboxGateway) request(ctx context.Context, name string, op Probe) Sample {
	outlet := g.outlets[name]
	c := g.runner.c
	c.Metadata = false
	c.Probes = []Probe{op}
	return observe(ctx, c, outlet, g.runner.routeFor(outlet))
}

func (g *sandboxGateway) listen(ctx context.Context, path string) (func(), error) {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0700); err != nil {
		return nil, err
	}
	st, err := os.Stat(dir)
	if err != nil {
		return nil, err
	}
	if !st.IsDir() || st.Mode().Perm()&0077 != 0 {
		return nil, errors.New("socket parent must be a private directory")
	}
	listener, err := net.Listen("unix", path)
	if err != nil {
		return nil, err
	}
	if err = os.Chmod(path, 0600); err != nil {
		listener.Close()
		return nil, err
	}
	server := &http.Server{Handler: g, ReadHeaderTimeout: 5 * time.Second, BaseContext: func(net.Listener) context.Context { return ctx }}
	transport := &http.Transport{DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "unix", path)
	}}
	g.client = &http.Client{Transport: transport}
	go server.Serve(listener)
	return func() { server.Close(); transport.CloseIdleConnections(); listener.Close() }, nil
}

func (g *sandboxGateway) throughEntry(ctx context.Context, name string) (s Sample, err error) {
	req, err := http.NewRequestWithContext(ctx, "POST", "http://sandbox/run?operation="+url.QueryEscape(name), nil)
	if err != nil {
		return s, err
	}
	resp, err := g.client.Do(req)
	if err != nil {
		return s, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return s, fmt.Errorf("sandbox HTTP %d", resp.StatusCode)
	}
	err = json.NewDecoder(resp.Body).Decode(&s)
	return s, err
}

func operationEvidence(s Sample, name string) Evidence {
	// First and last records are boundary echoes.
	for i := 1; i+1 < len(s.Evidence); i++ {
		if s.Evidence[i].Name == name {
			return s.Evidence[i]
		}
	}
	return Evidence{}
}

func usable(s Sample, name string) bool {
	e := operationEvidence(s, name)
	return s.Identity == "VERIFIED" && !e.Fixture && e.Status == "AVAILABLE" && (e.Level == "L2" || e.Level == "L3") && e.PathEvidence != "target IP differs from echo" && e.PathEvidence != "target IP field missing or invalid"
}

type switchEvent struct {
	At                                                      time.Time
	Action, Operation, From, To, ObservedIP, Status, Detail string
	Triggers                                                []PrecheckTrigger
}

// A single controller writes routes; socket clients only read them. A failed
// trial is restored before another candidate is tried, even on cancellation.
func (g *sandboxGateway) reconcile(ctx context.Context, name string, samples map[string]Sample, manual bool, emit func(switchEvent) error) error {
	primary := g.runner.c.Sandbox.Primary
	from := g.active(name)
	before := samples[from]
	triggers := before.PrecheckTriggers
	if manual {
		triggers = []PrecheckTrigger{{Outlet: from, Reason: "manual_test"}}
	}
	event := func(action, to string, s Sample, detail string) error {
		return emit(switchEvent{time.Now().UTC(), action, name, from, to, s.IP, operationEvidence(s, name).Status, detail, triggers})
	}
	currentGood := usable(before, name)
	if before.Identity == "VERIFIED" {
		g.lastIP[name] = before.IP
	}
	// Recovery to a verified primary is also a real, verified switch.
	recovering := from != primary && usable(samples[primary], name)
	if currentGood && !recovering {
		return nil
	}
	if !recovering {
		failed := slices.Contains(before.FailedOperations, name)
		if !failed {
			return nil
		} // UNKNOWN or a weak country label alone cannot move traffic.
		permitted := manual || before.Role == "candidate"
		for _, tr := range triggers {
			if tr.Outlet == from && (tr.Reason != "persistent_business_failure" || tr.Operation == name) {
				permitted = true
			}
		}
		if !permitted {
			return nil
		}
	}
	// Prefer native alternatives regardless of their position in configuration.
	var order []string
	if recovering {
		order = append(order, primary)
	}
	for _, role := range []string{"native", "candidate"} {
		for _, o := range g.runner.c.Outlets {
			if !o.Disabled && o.Role == role && o.Name != from && !(recovering && o.Name == primary) {
				order = append(order, o.Name)
			}
		}
	}
	currentIP := before.IP
	if currentIP == "" {
		currentIP = g.lastIP[name]
	}
	if currentIP == "" {
		if ip, err := netip.ParseAddr(g.outlets[from].ExpectedIP); err == nil {
			currentIP = ip.String()
		}
	}
	for _, to := range order {
		if err := ctx.Err(); err != nil {
			return err
		}
		candidate := samples[to]
		if !usable(candidate, name) || currentIP == "" || candidate.IP == currentIP {
			continue
		}
		if candidate.Role == "candidate" && !slices.Contains(candidate.Recommended, name) {
			continue
		}
		// Confirm the old business through the same endpoint before acting on its sampled failure.
		old, err := g.throughEntry(ctx, name)
		if err != nil {
			return err
		}
		if err = event("entry_before", to, old, ""); err != nil {
			return err
		}
		if !recovering && (!slices.Contains(old.FailedOperations, name) || usable(old, name)) {
			return event("kept_current", from, old, "current operation no longer explicitly failing")
		}
		if old.IP != "" && old.IP == candidate.IP {
			continue
		}
		trial := g.request(ctx, to, g.probes[name])
		err = ctx.Err()
		if err == nil && trial.Outlet == to && trial.IP == candidate.IP && usable(trial, name) {
			if logErr := event("committed", to, trial, "same entry reverified operation and egress"); logErr != nil {
				g.set(name, from)
				return logErr
			}
			g.set(name, to)
			g.lastIP[name] = trial.IP
			return nil
		}
		g.set(name, from)
		detail := trial.Reason + " " + operationEvidence(trial, name).Detail
		if err != nil {
			detail = err.Error()
		}
		if logErr := event("trial_failed", to, trial, detail); logErr != nil {
			return logErr
		}
		restored, err := g.throughEntry(ctx, name)
		if err != nil {
			return err
		}
		if err = event("rolled_back", from, restored, "prior selection restored; business status reported independently"); err != nil {
			return err
		}
		if currentGood {
			return nil
		}
	}
	return event("no_usable_alternative", from, before, "prior selection retained")
}

func runSandbox(ctx context.Context, args []string, w io.Writer) error {
	f := flag.NewFlagSet("sandbox", flag.ContinueOnError)
	cfg := f.String("config", "", "sandbox configuration")
	db := f.String("db", "", "private test database")
	sock := f.String("socket", "", "private Unix socket")
	once := f.Bool("once", false, "one monitoring cycle")
	manual := f.Bool("manual", false, "test alternatives during the first cycle")
	if err := f.Parse(args); err != nil {
		return err
	}
	if *cfg == "" || *db == "" || *sock == "" || f.NArg() != 0 {
		return errors.New("sandbox requires --config, --db, --socket")
	}
	c, err := configuration(*cfg)
	if err != nil {
		return err
	}
	r := runner{c, *db, func(o Outlet) route { return route{out: o, timeout: c.timeout()} }}
	g, err := newGateway(r)
	if err != nil {
		return err
	}
	if g.pool != nil {
		defer g.pool.close()
		g.pool.restore(ctx)
	}
	closeServer, err := g.listen(ctx, *sock)
	if err != nil {
		return err
	}
	defer closeServer()
	if c.Sandbox.Client != nil {
		stop, err := g.listenClient(ctx)
		if err != nil {
			return err
		}
		defer stop()
	}
	enc := json.NewEncoder(w)
	var schedule *healthLoop
	if c.Sandbox.Health != nil {
		schedule = newHealthLoop(*c.Sandbox.Health)
	}
	for cycle := 1; ; cycle++ {
		samples := map[string]Sample{}
		force := *manual && cycle == 1
		for _, op := range c.Sandbox.Operations {
			if g.outlets[g.active(op)].Role == "candidate" {
				force = true
			}
		}
		if g.pool != nil {
			force = true
			r = g.pool.cycleRunner()
		}
		err = r.cycle(ctx, "sandbox", "", force, func(s Sample) error {
			samples[s.Outlet] = s
			return enc.Encode(struct {
				Cycle  int
				Sample Sample
			}{cycle, s})
		})
		if err != nil {
			return err
		}
		if g.pool != nil {
			err = g.pool.step(ctx, samples, func(v any) error { return enc.Encode(map[string]any{"Cycle": cycle, "Pool": v}) })
			if err != nil {
				return err
			}
		} else {
			for _, name := range c.Sandbox.Operations {
				err = g.reconcile(ctx, name, samples, *manual && cycle == 1, func(ev switchEvent) error {
					return enc.Encode(struct {
						Cycle int
						Event switchEvent
					}{cycle, ev})
				})
				if err != nil {
					return err
				}
			}
		}
		if err = enc.Encode(struct {
			Cycle    int
			Complete bool
		}{cycle, true}); err != nil {
			return err
		}
		if *once {
			return nil
		}
		if schedule != nil {
			if cycle == 1 {
				for op := range g.probes {
					out := g.active(op)
					h := g.pool.state.Health[out][op]
					if h != nil && (h.Failures > 0 || h.PolicyFailures > 0) {
						schedule.confirm = after(time.Now(), c.Sandbox.Health.RecheckSeconds)
						break
					}
				}
			}
			reason, e := schedule.next(ctx, g, func(ev healthEvent) error { return enc.Encode(map[string]any{"HealthTier": ev}) })
			if e != nil {
				return e
			}
			if e = enc.Encode(map[string]string{"FullScan": reason}); e != nil {
				return e
			}
			continue
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(time.Duration(c.IntervalSeconds) * time.Second):
		}
	}
}
