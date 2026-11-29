package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	bolt "go.etcd.io/bbolt"
	"io"
	"os"
	"slices"
	"strings"
	"time"
)

const googleCorrection = "https://support.google.com/maps/workflow/9308722?hl=en"

func (w *recWorker) material(t recoveryTask, kind string) string {
	var b strings.Builder
	if kind == "operator" {
		fmt.Fprintln(&b, "Operator ticket draft — please confirm the deployment country and the covering registry/geofeed reference.")
	} else {
		fmt.Fprintln(&b, "Google IP country correction draft")
		fmt.Fprintln(&b, googleCorrection)
	}
	fmt.Fprintf(&b, "Native public IP: %s (IPv%d)\nRequested country: %s\nNetwork: %s AS%v %s\n", t.IP, t.Family, t.Target, t.Authority.Prefix, t.Authority.ASNs, t.Authority.Operator)
	if w.p.ProviderCountry != "" && w.p.ProviderReference != "" {
		fmt.Fprintf(&b, "Operator-supplied deployment evidence (user-provided): %s — %s\n", w.p.ProviderCountry, w.p.ProviderReference)
	} else {
		fmt.Fprintln(&b, "Provider confirmation of physical deployment: unavailable; obtain confirmation before representing it as verified.")
	}
	fmt.Fprintf(&b, "RIR registered country: %s\nGeofeed: %s %s %s (%s)\nFirst abnormal UTC: %s\nLatest native observation UTC: %s\n", t.Authority.RegisteredCountry, t.Authority.URL, t.Authority.FeedPrefix, t.Authority.FeedCountry, t.Authority.Result, t.FirstBad.Format(time.RFC3339), t.LastSeen.Format(time.RFC3339))
	for _, op := range w.p.Products {
		v := t.Products[op]
		if v != nil {
			fmt.Fprintf(&b, "%s: %s, %s, %s, SHA256 %s\n", op, v.Status, v.Raw, v.Level, v.Hash)
		}
	}
	fmt.Fprintf(&b, "Submitted date recorded by operator: %s\nPlease review the observed product-country discrepancy. Source address and address family were checked by the native probes.\n", t.Submitted)
	return b.String()
}
func recoveryCLI(ctx context.Context, args []string, out io.Writer) error {
	if len(args) == 0 {
		return errors.New("recovery run|maintain|public-activity|status|report|history|prepare|submitted|pause|resume|authority")
	}
	action := args[0]
	f := flag.NewFlagSet("recovery "+action, flag.ContinueOnError)
	cfg := f.String("config", "", "configuration")
	db := f.String("db", "", "separate recovery bbolt")
	id := f.String("id", "", "task ID")
	exp := f.String("experiment", "", "A through E; omit to pause whole task")
	kind := f.String("kind", "google", "google or operator")
	file := f.String("out", "", "local draft path")
	date := f.String("date", "", "actual user-confirmed submission YYYY-MM-DD")
	once := f.Bool("once", false, "one observation or maintenance round")
	asJSON := f.Bool("json", false, "JSON output")
	poolDB := f.String("pool-db", "", "optional sandbox database path for committed return events")
	module := f.String("module", "auto", "maintenance module: auto, google, or trust")
	interval := f.Int("interval", 0, "override maintenance interval in seconds (default 1200)")
	jitter := f.Int("jitter", -1, "override maintenance random delay in seconds (default 180; 0 disables)")
	noJitter := f.Bool("no-jitter", false, "disable random slot delay for maintain")
	lockPath := f.String("lock", "", "override anti-overlap lock file path for maintain")
	if e := f.Parse(args[1:]); e != nil {
		return e
	}
	if *db == "" || *cfg == "" || f.NArg() != 0 {
		return errors.New("specify --config and --db")
	}
	c, e := configuration(*cfg)
	if e != nil {
		return e
	}
	w, e := recoveryWorker(c, *db)
	if e != nil {
		return e
	}
	if action == "maintain" {
		if *interval < 0 || (*interval > 0 && *interval < 60) {
			return errors.New("maintain --interval must be at least 60 seconds")
		}
		if *jitter < -1 {
			return errors.New("maintain --jitter must be nonnegative")
		}
		return w.maintainLoop(ctx, *id, *module, *once, *interval, *jitter, *noJitter, *lockPath, out)
	}
	if action == "run" {
		for {
			if e = w.round(ctx); e != nil {
				return e
			}
			fmt.Fprintln(out, time.Now().UTC().Format(time.RFC3339), "recovery round complete")
			if *once {
				return nil
			}
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-time.After(time.Duration(w.p.IntervalSeconds) * time.Second):
			}
		}
	}
	list, e := w.tasks()
	if e != nil {
		return e
	}
	if action == "status" || action == "report" {
		visible := []recoveryTask{}
		for _, v := range list {
			if v.Incidents > 0 && (*id == "" || *id == v.ID) {
				visible = append(visible, v)
			}
		}
		var returns []poolEvent
		coverage := "not supplied"
		if *poolDB != "" {
			raw, err := os.ReadFile(*poolDB + ".pool.json")
			var state poolState
			if err == nil && json.Unmarshal(raw, &state) == nil {
				coverage = "retained committed return events"
				for _, ev := range state.NativeReturns {
					for _, v := range visible {
						if ev.IP == v.IP && ev.To == v.Outlet && !v.FirstBad.After(ev.At) {
							returns = append(returns, ev)
							break
						}
					}
				}
			} else {
				coverage = "pool state unavailable"
			}
		}
		if *asJSON {
			return json.NewEncoder(out).Encode(map[string]any{"tasks": visible, "native_return_evidence": coverage, "native_return_count": len(returns), "native_returns": returns})
		}
		for _, t := range visible {
			fmt.Fprintf(out, "%s %s IPv%d %s %s episodes=%d recurrences=%d observed=%s first=%s last=%s prepared=%d submitted=%d\n", t.ID, t.Node, t.Family, t.IP, t.State, t.Incidents, t.Recurrences, time.Duration(t.ObservedMillis)*time.Millisecond, t.FirstBad.Format(time.RFC3339), t.LastSeen.Format(time.RFC3339), t.Reports, t.Submissions)
			if action == "report" {
				for op, p := range t.Products {
					fmt.Fprintf(out, "  %s %s required=%t stable=%t good=%d since=%s\n", op, p.Status, p.Required, p.Stable, p.Good, p.GoodSince.Format(time.RFC3339))
				}
				for x, a := range t.Experiments {
					fmt.Fprintf(out, "  experiment %s count=%d evidence_bytes=%d elapsed_ms=%d %s\n", x, a.Count, a.Bytes, a.Millis, a.Result)
				}
			}
		}
		fmt.Fprintf(out, "native returns: %d (%s)\n", len(returns), coverage)
		return nil
	}
	var task *recoveryTask
	for i := range list {
		if list[i].ID == *id {
			task = &list[i]
		}
	}
	if task == nil {
		return errors.New("specify an existing task --id")
	}
	switch action {
	case "public-activity":
		if task.Target != "JP" || task.PausedExperiments["B"] {
			return errors.New("public JP activity requires an unpaused JP experiment")
		}
		return w.research(ctx, *task, "public-activity", out)
	case "research-score":
		return w.research(ctx, *task, "iplark", out)
	case "research-sample":
		return w.research(ctx, *task, "", out)
	case "portal-check":
		return w.research(ctx, *task, *kind, out)
	case "history":
		return recTx(*db, false, func(tx *bolt.Tx) error {
			root := tx.Bucket([]byte("recovery-history-v1"))
			if root == nil {
				return nil
			}
			b := root.Bucket([]byte(*id))
			if b == nil {
				return nil
			}
			return b.ForEach(func(_, v []byte) error { _, e := fmt.Fprintln(out, string(v)); return e })
		})
	case "authority":
		for _, o := range c.Outlets {
			if o.Name == w.p.AuthorityOutlet && !o.Disabled {
				if task.State == "PAUSED" || task.PausedExperiments["D"] {
					return errors.New("authority tracking paused")
				}
				return w.enrich(ctx, *task, o, true)
			}
		}
		return errors.New("set AuthorityOutlet")
	case "prepare":
		if task.Incidents == 0 || *file == "" || !slices.Contains([]string{"google", "operator"}, *kind) {
			return errors.New("prepare requires confirmed task, --kind google|operator and --out")
		}
		if e = atomicDoc(*file, []byte(w.material(*task, *kind))); e != nil {
			return e
		}
		return w.change(*id, "draft", func(t *recoveryTask) (string, error) {
			t.Reports++
			if *kind == "google" {
				t.Prepared = time.Now().UTC().Format(time.RFC3339)
				if t.State == "MAINTAINING" {
					t.State = "CORRECTION_PREPARED"
				}
			}
			return *kind + " draft generated locally", nil
		})
	case "submitted":
		d, e := time.Parse("2006-01-02", *date)
		if e != nil || d.After(time.Now().UTC()) || d.Format("2006-01-02") < task.FirstBad.UTC().Format("2006-01-02") {
			return errors.New("supply actual submission date within the observed incident")
		}
		return w.change(*id, "submitted", func(t *recoveryTask) (string, error) {
			if t.Submitted == *date {
				return "", nil
			}
			if t.Submitted != "" {
				return "", errors.New("a submission is already recorded")
			}
			if t.Prepared == "" {
				return "", errors.New("prepare the correction material first")
			}
			t.Submitted = *date
			t.Submissions++
			if t.State == "CORRECTION_PREPARED" || t.State == "MAINTAINING" {
				t.State = "CORRECTION_SUBMITTED"
			}
			return "user confirmed submission on " + *date, nil
		})
	case "pause", "resume":
		if *exp != "" && !slices.Contains([]string{"A", "B", "C", "D", "E"}, *exp) {
			return errors.New("unknown experiment")
		}
		e = w.change(*id, action, func(t *recoveryTask) (string, error) {
			if *exp != "" {
				t.PausedExperiments[*exp] = action == "pause"
				return action + " experiment " + *exp, nil
			}
			if action == "pause" {
				if t.State == "PAUSED" {
					return "", nil
				}
				invalidate(t)
				t.State = "PAUSED"
			} else if t.State == "PAUSED" {
				t.State = "MAINTAINING"
				invalidate(t)
			} else {
				return "", nil
			}
			return action + " native task", nil
		})
		if e != nil {
			return e
		}
		return w.gate()
	}
	return errors.New("unknown recovery command")
}
