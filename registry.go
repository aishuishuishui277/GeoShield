package main

import (
	"context"
	"encoding/csv"
	"encoding/json"
	"fmt"
	"io"
	"net/netip"
	"net/url"
	"os"
	"strings"
)

type Registry struct {
	ViaOutlet                                                                  string `json:",omitempty"`
	GeofeedURLs                                                                []string
	Prefix, Operator, RegisteredCountry, TraceCountry, FeedCountry, FeedPrefix string
	ASNs                                                                       []string
	Differences                                                                []string
	Evidence                                                                   []Evidence
}

func lookupJSON(ctx context.Context, r route, m *Registry, name, endpoint string, out any) bool {
	ev := r.fetch(ctx, Probe{Name: name, URL: endpoint, Kind: "reference"})
	m.Evidence = append(m.Evidence, ev)
	return ev.Code == 200 && ev.Status != "NETWORK_ERROR" && json.Unmarshal([]byte(ev.Raw), out) == nil
}
func localFeed(file, ip string) (string, string, error) {
	f, e := os.Open(file)
	if e != nil {
		return "", "", e
	}
	defer f.Close()
	reader := csv.NewReader(f)
	reader.FieldsPerRecord = -1
	reader.Comment = '#'
	reader.TrimLeadingSpace = true
	addr, _ := netip.ParseAddr(ip)
	bits := -1
	country := ""
	prefix := ""
	for {
		v, e := reader.Read()
		if e == io.EOF {
			break
		}
		if e != nil {
			return "", "", e
		}
		if len(v) < 2 {
			continue
		}
		p, e := netip.ParsePrefix(v[0])
		if e == nil && p.Contains(addr) && p.Bits() > bits {
			bits = p.Bits()
			country = v[1]
			prefix = p.String()
		}
	}
	return prefix, country, nil
}
func registry(ctx context.Context, c Config, r route, ip string) (m Registry) {
	m.ViaOutlet = r.out.Name
	subject, err := netip.ParseAddr(ip)
	if err != nil {
		return
	}
	var bgp struct {
		Data struct {
			Prefix string
			ASNs   []any
		}
	}
	if lookupJSON(ctx, r, &m, "RIPE RIS origin", "https://stat.ripe.net/data/network-info/data.json?resource="+ip, &bgp) && validPrefix(bgp.Data.Prefix, ip) {
		m.Prefix = bgp.Data.Prefix
		for _, a := range bgp.Data.ASNs {
			m.ASNs = append(m.ASNs, fmt.Sprint(a))
		}
		if len(m.ASNs) > 0 {
			var as struct{ Data struct{ Holder string } }
			if lookupJSON(ctx, r, &m, "RIPE first origin holder", "https://stat.ripe.net/data/as-overview/data.json?resource=AS"+url.QueryEscape(m.ASNs[0]), &as) {
				m.Operator = as.Data.Holder
			}
		}
	}
	// Use IANA bootstrap by longest prefix, then query the corresponding RIR.
	var boot struct{ Services [][][]string }
	if lookupJSON(ctx, r, &m, "IANA RDAP bootstrap", fmt.Sprintf("https://data.iana.org/rdap/ipv%d.json", family(subject)), &boot) {
		best := -1
		base := ""
		for _, service := range boot.Services {
			if len(service) != 2 {
				continue
			}
			for _, prefix := range service[0] {
				p, e := netip.ParsePrefix(prefix)
				if e != nil || p.Bits() <= best || !validPrefix(prefix, ip) {
					continue
				}
				for _, u := range service[1] {
					if strings.HasPrefix(u, "https://") {
						base = u
						best = p.Bits()
						break
					}
				}
			}
		}
		if base != "" {
			var rd struct {
				Country, StartAddress, EndAddress string
				Links                             []struct{ Rel, Href string }
			}
			if lookupJSON(ctx, r, &m, "RIR network registration", strings.TrimRight(base, "/")+"/ip/"+ip, &rd) {
				a, _ := netip.ParseAddr(ip)
				lo, e := netip.ParseAddr(rd.StartAddress)
				hi, e2 := netip.ParseAddr(rd.EndAddress)
				if e == nil && e2 == nil && lo.Compare(a) <= 0 && hi.Compare(a) >= 0 {
					m.RegisteredCountry = rd.Country
					for _, link := range rd.Links {
						u, err := url.Parse(link.Href)
						if link.Rel == "geofeed" && err == nil && u.Scheme == "https" && u.Hostname() != "" && u.User == nil {
							m.GeofeedURLs = append(m.GeofeedURLs, link.Href)
						}
					}
				}
			}
		}
	}
	if c.GeofeedFile != "" {
		p, cc, e := localFeed(c.GeofeedFile, ip)
		if e == nil {
			m.FeedCountry = cc
			m.FeedPrefix = p
		} else {
			m.Differences = append(m.Differences, "local RFC 8805 file: "+e.Error())
		}
	}
	return
}
func compareSources(s *Sample) {
	m := &s.Metadata
	for _, e := range s.Evidence {
		if e.Name == "echo-after" && e.Code == 200 {
			m.TraceCountry = traceField(e.Raw, "loc")
		}
	}
	for _, v := range []struct{ name, cc string }{{"RIR registration", m.RegisteredCountry}, {"Cloudflare trace", m.TraceCountry}, {"operator geofeed", m.FeedCountry}} {
		if v.cc != "" && s.ExpectedCountry != "" && v.cc != s.ExpectedCountry {
			m.Differences = append(m.Differences, v.name+" "+v.cc+" vs expected "+s.ExpectedCountry)
		}
	}
}
