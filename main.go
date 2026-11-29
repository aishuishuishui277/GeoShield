package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"
	"time"
)

func reportLine(w io.Writer, s Sample) error {
	if _, err := fmt.Fprintf(w, "%s  %s IPv%d  ip=%s  path=%s  geo=%s  %s\n", s.Started.Format(time.RFC3339), s.Outlet, s.Family, s.IP, s.Identity, s.Geo, s.Reason); err != nil {
		return err
	}
	if len(s.BusinessTriggers) > 0 {
		fmt.Fprintf(w, "  repeated operation failures=%v\n", s.BusinessTriggers)
	}
	if len(s.PrecheckTriggers) > 0 {
		fmt.Fprintf(w, "  precheck triggers=%+v\n", s.PrecheckTriggers)
	}
	for _, e := range s.Evidence {
		fmt.Fprintf(w, "  %-23s %-17s HTTP %-3d %5dms  %s %s\n", e.Name, e.Status, e.Code, e.DurationMS, e.Country, e.Detail+" "+e.PathEvidence+" "+e.Level)
	}
	fmt.Fprintf(w, "  BGP %s AS%v %s   auxiliary=%v\n", s.Metadata.Prefix, s.Metadata.ASNs, s.Metadata.Operator, s.Metadata.Differences)
	if len(s.Changes) > 0 {
		fmt.Fprintf(w, "  changes %v\n", s.Changes)
	}
	if s.Role == "candidate" {
		fmt.Fprintf(w, "  recommended operations=%v; verified source subset=%v (%s)\n", s.Recommended, s.SourceVerifiedRecommended, s.RecommendationNote)
	}
	if s.Timeline.Active {
		fmt.Fprintf(w, "  incident confirmed %s  recovery samples %d\n", s.Timeline.Confirmed.Format(time.RFC3339), s.Timeline.Good)
	}
	return nil
}

type runner struct {
	c        Config
	db       string
	routeFor func(Outlet) route
}

func (a runner) cycle(ctx context.Context, cmd, name string, all bool, emit func(Sample) error) error {
	natives := map[string]Sample{}
	var triggers []PrecheckTrigger
	monitor := cmd == "monitor" || cmd == "sandbox"
	hasCandidates := false
	nativeCount := 0
	found := name == ""
	for _, o := range a.c.Outlets {

		if o.Disabled {
			continue
		}
		if o.Role == "native" {
			nativeCount++
		}
		if o.Role == "candidate" {
			hasCandidates = true
		}
		if o.Name == name {
			found = true
		}
	}
	if cmd == "sandbox" && nativeCount > 1 {
		hasCandidates = true
	}
	if !found {
		return fmt.Errorf("outlet %q not found", name)
	}
	for _, role := range []string{"native", "candidate"} {
		for _, o := range a.c.Outlets {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			if o.Disabled || o.Role != role {
				continue
			}
			if role == "candidate" && !(all || cmd == "outlets" || cmd == "diagnose" || (monitor && len(triggers) > 0) || cmd == "test" && name == o.Name) {
				continue
			}
			if cmd == "test" && name != "" && role == "candidate" && name != o.Name {
				continue
			}
			c := a.c
			referenceOnly := cmd == "test" && name != "" && o.Name != name
			if referenceOnly && role == "native" {
				for _, v := range a.c.Outlets {
					if v.Name == name && v.Role == "native" {
						referenceOnly = false
						break
					}
				}
				if !referenceOnly {
					continue
				}
			}
			if cmd == "outlets" || referenceOnly {
				c.Probes = nil
				c.Metadata = false
			}
			var maintenance string
			if c.Metadata && cmd == "sandbox" && c.Sandbox != nil && c.Sandbox.Pool != nil {
				maintenance = c.Sandbox.Pool.MaintenanceOutlet
				if maintenance != "" {
					c.Metadata = false
				}
			}
			s := observe(ctx, c, o, a.routeFor(o))
			if maintenance != "" && s.IP != "" {
				for _, ref := range a.c.Outlets {
					if !ref.Disabled && ref.Name == maintenance {
						s.Metadata = registry(ctx, a.c, a.routeFor(ref), s.IP)
						break
					}
				}
			}
			if ctx.Err() != nil {
				return ctx.Err()
			}
			s.monitorCandidates = monitor && hasCandidates
			compareSources(&s)
			if role == "native" {
				natives[o.Name] = s
			}
			if referenceOnly {
				continue
			}
			if role == "candidate" {
				s.PrecheckTriggers = triggers
				if cmd == "test" || cmd == "diagnose" {
					s.PrecheckTriggers = []PrecheckTrigger{{Outlet: o.Name, Reason: "manual_test"}}
				}
				recommendation(&s, natives)
			}
			if cmd != "outlets" {
				if err := persist(a.db, &s, c); err != nil {
					return err
				}
			}
			if role == "native" {
				triggers = append(triggers, s.PrecheckTriggers...)
			}
			if err := emit(s); err != nil {
				return err
			}
		}
	}
	return nil
}

const usage = "geoshield 1.1.0 | recovery | pool-report | sandbox | scan | outlets | test --outlet NAME / --all | status | diagnose | history | monitor | report | example | version\nOptions after command: --config FILE --db FILE --json --limit N --once"

func run(ctx context.Context, args []string, w io.Writer) error {
	if len(args) == 0 || args[0] == "--help" || args[0] == "help" {
		fmt.Fprintln(w, usage)
		return nil
	}
	cmd := args[0]
	enc := json.NewEncoder(w)
	if cmd == "version" {
		fmt.Fprintln(w, "GeoShield 1.1.0")
		return nil
	}
	if cmd == "example" {
		enc.SetIndent("", "  ")
		return enc.Encode(defaults())
	}
	if cmd == "recovery" {
		return recoveryCLI(ctx, args[1:], w)
	}
	if cmd == "validate" {
		if len(args) != 2 {
			return fmt.Errorf("validate requires configuration path")
		}
		c, e := configuration(args[1])
		if e != nil {
			return e
		}
		if c.Recovery != nil {
			if _, e = recoveryWorker(c, "/dev/null"); e != nil {
				return e
			}
		}
		if c.Sandbox != nil {
			_, e = newGateway(runner{c: c, db: "/dev/null"})
			return e
		}
		return nil
	}
	if cmd == "sandbox" {
		return runSandbox(ctx, args[1:], w)
	}
	f := flag.NewFlagSet(cmd, flag.ContinueOnError)
	cfg := f.String("config", "", "JSON configuration")
	data := os.Getenv("XDG_STATE_HOME")
	if data == "" {
		home, _ := os.UserHomeDir()
		data = filepath.Join(home, ".local", "state")
	}
	db := f.String("db", filepath.Join(data, "geoshield", "observations.db"), "local evidence database")
	jsonMode := f.Bool("json", false, "full JSON lines, one sample per line")
	name := f.String("outlet", "", "outlet name")
	all := f.Bool("all", false, "all candidates")
	limit := f.Int("limit", 0, "maximum saved samples to print (0 = all)")
	once := f.Bool("once", false, "one monitoring cycle")
	if err := f.Parse(args[1:]); err != nil {
		return err
	}
	if f.NArg() != 0 {
		return fmt.Errorf("unexpected arguments")
	}
	emit := func(s Sample) error {
		if *jsonMode || cmd == "report" {
			return enc.Encode(s)
		}
		return reportLine(w, s)
	}
	switch cmd {
	case "pool-report":
		return poolReport(*db, w, *limit)
	case "history", "report", "status":
		return readSamples(*db, cmd == "status", *limit, emit)
	case "scan", "outlets", "test", "diagnose", "monitor":
	default:
		return fmt.Errorf("unknown command %q", cmd)
	}
	if cmd == "test" && !*all && *name == "" {
		return fmt.Errorf("test needs --all or --outlet NAME")
	}
	if *all && cmd != "test" || *name != "" && cmd != "test" {
		return fmt.Errorf("outlet selection applies to test")
	}
	c, e := configuration(*cfg)
	if e != nil {
		return e
	}
	a := runner{c, *db, func(o Outlet) route { return route{out: o, timeout: c.timeout()} }}
	for {
		if e = a.cycle(ctx, cmd, *name, *all, emit); e != nil {
			return e
		}
		if cmd != "monitor" || *once {
			return nil
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(time.Duration(c.IntervalSeconds) * time.Second):
		}
	}
}
func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err := run(ctx, os.Args[1:], os.Stdout); err != nil && ctx.Err() == nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
