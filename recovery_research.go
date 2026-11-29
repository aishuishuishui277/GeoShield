package main

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"strings"
	"time"
)

// Read-only for the recovery database. The caller journals these requests separately.
func (w *recWorker) research(ctx context.Context, task recoveryTask, channel string, out io.Writer) error {
	if task.Incidents == 0 || task.Node != w.p.Node || task.State == "PAUSED" || task.State == "RECOVERED" {
		return errors.New("requires active abnormal native task")
	}
	for _, o := range w.c.Outlets {
		if !nativeOutlet(o) || o.ProxySocket != "" || o.ProxyPasswordFile != "" || o.Name != task.Outlet || o.Family != task.Family || o.Source != task.Source || o.Interface != task.Interface || !sameAddr(o.ExpectedIP, task.IP) {
			continue
		}
		r := w.routeFor(o)
		sample := Sample{Started: time.Now().UTC(), Role: o.Role, Kind: o.Kind, Outlet: o.Name, Family: o.Family, Source: o.Source, Interface: o.Interface, ExpectedIP: o.ExpectedIP}
		first := r.fetch(ctx, Probe{Name: "echo-before", Kind: "echo", URL: w.c.EchoBefore})
		sample.Evidence = append(sample.Evidence, first)
		reflected, ok := echoIP(first)
		local, _, err := net.SplitHostPort(first.Local)
		visits := 0
		if ok && err == nil && sameAddr(local, o.Source) && sameAddr(reflected.String(), task.IP) {
			if channel == "iplark" {
				sample.Evidence = append(sample.Evidence, r.fetch(ctx, Probe{Name: "IPLark quality", URL: "https://iplark.com/", Kind: "landing"}))
			} else if channel != "" && channel != "public-activity" {
				urls := map[string]string{"google": googleCorrection, "akile": "https://akile.io/console/workticket", "panstar": "https://panstar.ai/console/support/create"}
				target, exists := urls[channel]
				if !exists {
					return errors.New("unknown official channel")
				}
				sample.Evidence = append(sample.Evidence, r.fetch(ctx, Probe{Name: "official-portal", URL: target, Kind: "landing"}))
			} else {
				if channel == "public-activity" {
					actions := publicVisits(ctx, r.fetch, 5*time.Second)
					visits = len(actions)
					sample.Evidence = append(sample.Evidence, actions...)
				}
				for _, p := range w.c.Probes {
					if p.Fixture || p.SecretEnv != "" || p.Body != "" || (p.Method != "" && p.Method != "GET") {
						continue
					}
					if p.Kind == "variations-country" || p.Kind == "youtube-music" {
						sample.Evidence = append(sample.Evidence, r.fetch(ctx, p))
					}
				}
			}
			last := r.fetch(ctx, Probe{Name: "echo-after", Kind: "echo", URL: w.c.EchoAfter})
			sample.Evidence = append(sample.Evidence, last)
			sample.identity(first, last)
		}
		valid := bound(sample, o) && sameAddr(sample.IP, task.IP)
		result := map[string]any{"task": task.ID, "ip": task.IP, "family": task.Family, "time": sample.Started, "verified": valid, "observed": sample.IP, "before": reflected.String(), "state": task.State, "signs": task.Signs, "recovered": task.Recovered, "recurrences": task.Recurrences}
		var rows []map[string]any
		for _, e := range sample.Evidence {
			body := strings.ToLower(e.Raw)
			if channel == "iplark" && e.Name == "IPLark quality" && valid && e.Code == 200 {
				if score, ok := visibleIPLarkScore(e.Raw); ok {
					result["quality"] = score
				}
			}
			rows = append(rows, map[string]any{"name": e.Name, "target": e.Endpoint, "started": e.Started, "local": e.Local, "written": e.Stages["request_write"] == "complete", "status": e.Status, "code": e.Code, "country": e.Country, "detail": e.Detail, "duration_ms": e.DurationMS, "challenge_signal": strings.Contains(body, "our systems have detected unusual traffic") || strings.Contains(body, "verify you are human"), "sample_bytes": e.BodyRead, "redirect": e.Location})
		}
		result["requests"] = rows
		if channel == "public-activity" {
			counts := map[string]int{"public_visit": 0, "observation": 0, "correction": 0}
			for i, e := range sample.Evidence {
				category := "observation"
				if i > 0 && i <= visits {
					category = "public_visit"
				}
				rows[i]["category"] = category
				rows[i]["sha256"] = e.SHA256
				rows[i]["truncated"] = e.Truncated
				if e.Stages["request_write"] == "complete" {
					counts[category]++
				}
			}
			result["written_by_category"] = counts
		}
		return json.NewEncoder(out).Encode(result)
	}
	return errors.New("task native address, interface or family is absent from this configuration")
}
