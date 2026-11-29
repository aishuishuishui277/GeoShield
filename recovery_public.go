package main

import (
	"context"
	"strings"
	"time"
)

// Public content visits are recorded separately from regional observations.
var japanPublicPages = []Probe{
	{Name: "visit-search", Kind: "landing", URL: "https://www.google.com/search?q=Tokyo+Station&hl=ja&gl=jp"},
	{Name: "visit-maps", Kind: "landing", URL: "https://www.google.com/maps/search/?api=1&query=Tokyo+Station"},
	{Name: "visit-news", Kind: "landing", URL: "https://news.google.com/home?hl=ja&gl=JP&ceid=JP:ja"},
	{Name: "visit-about", Kind: "landing", URL: "https://about.google/"},
	{Name: "visit-connectivity", Kind: "landing", URL: "https://connectivitycheck.gstatic.com/generate_204"},
}

func publicVisits(ctx context.Context, fetch func(context.Context, Probe) Evidence, interval time.Duration) []Evidence {
	var visits []Evidence
	for i, page := range japanPublicPages {
		if i > 0 {
			select {
			case <-ctx.Done():
				return visits
			case <-time.After(interval):
			}
		}
		if ctx.Err() != nil {
			break
		}
		e := fetch(ctx, page)
		visits = append(visits, e)
		if e.Code == 429 || strings.Contains(strings.ToLower(e.Raw), "our systems have detected unusual traffic") {
			break
		}
	}
	return visits
}
