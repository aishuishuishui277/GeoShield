package main

import (
	"context"
	"encoding/csv"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/netip"
	"net/url"
	"sort"
	"strconv"
	"strings"
)

type feedRef struct{ URL, Source, Start, End string }
type feedReport struct {
	IP, Prefix, Operator, RegisteredCountry, Via, FeedPrefix, FeedCountry, Result, Digest, URL, Source string
	ASNs                                                                                               []string
	Attempts                                                                                           []string
	Evidence                                                                                           []Evidence
}

func feedURL(v string) bool {
	u, e := url.Parse(v)
	return e == nil && u.Scheme == "https" && u.Hostname() != "" && u.User == nil
}
func refsFor(text string) []string {
	var out []string
	for _, line := range strings.Split(text, "\n") {
		f := strings.Fields(strings.TrimSpace(line))
		if len(f) == 2 && strings.EqualFold(strings.TrimSuffix(f[0], ":"), "geofeed") && feedURL(f[1]) {
			out = append(out, f[1])
		}
	}
	return out
}
func endOf(p netip.Prefix) netip.Addr {
	a := p.Masked().Addr()
	b := a.AsSlice()
	for i := p.Bits(); i < len(b)*8; i++ {
		b[i/8] |= 1 << uint(7-i%8)
	}
	v, _ := netip.AddrFromSlice(b)
	return v
}
func span(v string) (netip.Addr, netip.Addr) {
	if p, e := netip.ParsePrefix(v); e == nil {
		return p.Masked().Addr(), endOf(p)
	}
	a, b, _ := strings.Cut(v, " - ")
	lo, _ := netip.ParseAddr(strings.TrimSpace(a))
	hi, _ := netip.ParseAddr(strings.TrimSpace(b))
	return lo, hi
}
func contains(lo, hi, ip netip.Addr) bool {
	return lo.IsValid() && ip.BitLen() == lo.BitLen() && lo.BitLen() == hi.BitLen() && lo.Compare(ip) <= 0 && hi.Compare(ip) >= 0
}
func feedRow(body, subject string, ref feedRef) (string, string, error) {
	addr, _ := netip.ParseAddr(subject)
	lo, _ := netip.ParseAddr(ref.Start)
	hi, _ := netip.ParseAddr(ref.End)
	r := csv.NewReader(strings.NewReader(strings.TrimPrefix(body, "\ufeff")))
	r.Comment = '#'
	r.FieldsPerRecord = -1
	r.TrimLeadingSpace = true
	best := -1
	prefix, cc := "", ""
	conflict := false
	for {
		v, e := r.Read()
		if e == io.EOF {
			break
		}
		if e != nil {
			return "", "", e
		}
		if len(v) < 2 {
			continue
		}
		p, e := netip.ParsePrefix(strings.TrimSpace(v[0]))
		if e != nil || !p.Contains(addr) || !contains(lo, hi, p.Masked().Addr()) || !contains(lo, hi, endOf(p)) {
			continue
		}
		country := strings.ToUpper(strings.TrimSpace(v[1]))
		if country != "" && !validCC(country) {
			continue
		}
		if p.Bits() == best && country != cc {
			conflict = true
		}
		if p.Bits() > best {
			best = p.Bits()
			prefix = p.Masked().String()
			cc = country
			conflict = false
		}
	}
	if conflict {
		return prefix, "", fmt.Errorf("conflicting equally specific rows")
	}
	return prefix, cc, nil
}
func (w *recWorker) authority(ctx context.Context, out Outlet, ip string) feedReport {
	r := w.routeFor(out)
	cfg := w.c
	cfg.GeofeedFile = ""
	m := registry(ctx, cfg, r, ip)
	rep := feedReport{IP: ip, Prefix: m.Prefix, Operator: m.Operator, RegisteredCountry: m.RegisteredCountry, Via: out.Name, ASNs: m.ASNs, Evidence: m.Evidence, Result: "no published reference found in queried records"}
	var refs []feedRef
	subject, _ := netip.ParseAddr(ip)
	add := func(v, src string, lo, hi netip.Addr) {
		if feedURL(v) && contains(lo, hi, subject) {
			refs = append(refs, feedRef{v, src, lo.String(), hi.String()})
		}
	}
	// RIR bootstrap may delegate to the current registry via an HTTPS referral.
	for _, initial := range m.Evidence {
		if initial.Name != "RIR network registration" {
			continue
		}
		prev := initial
		seen := map[string]bool{}
		for i := 0; i < 3 && prev.Code >= 300 && prev.Code < 400 && feedURL(prev.Location) && !seen[prev.Location]; i++ {
			seen[prev.Location] = true
			prev = r.fetch(ctx, Probe{Name: "RIR network registration", Kind: "geofeed", URL: prev.Location})
			rep.Evidence = append(rep.Evidence, prev)
		}
	}
	for _, ev := range rep.Evidence {
		if ev.Name != "RIR network registration" || ev.Code != 200 || ev.Truncated {
			continue
		}
		var rd struct {
			Country, StartAddress, EndAddress string
			Links                             []struct{ Rel, Href string }
			Remarks                           []struct{ Description []string }
		}
		if json.Unmarshal([]byte(ev.Raw), &rd) != nil {
			continue
		}
		lo, _ := netip.ParseAddr(rd.StartAddress)
		hi, _ := netip.ParseAddr(rd.EndAddress)
		if contains(lo, hi, subject) && validCC(rd.Country) {
			rep.RegisteredCountry = rd.Country
		}
		for _, l := range rd.Links {
			if l.Rel == "geofeed" {
				add(l.Href, "RIR RDAP reference", lo, hi)
			}
		}
		for _, remark := range rd.Remarks {
			for _, l := range remark.Description {
				for _, v := range refsFor(l) {
					add(v, "RIR RDAP remarks", lo, hi)
				}
			}
		}
	}
	ev := r.fetch(ctx, Probe{Name: "RIR inetnum references via RIPEstat", URL: "https://stat.ripe.net/data/whois/data.json?resource=" + url.QueryEscape(ip), Kind: "reference"})
	rep.Evidence = append(rep.Evidence, ev)
	var who struct {
		Data struct {
			Records [][]struct{ Key, Value string }
		}
	}
	if ev.Code == 200 && !ev.Truncated && json.Unmarshal([]byte(ev.Raw), &who) == nil {
		for _, rec := range who.Data.Records {
			var lo, hi netip.Addr
			var urls []string
			source := ""
			for _, a := range rec {
				switch strings.ToLower(a.Key) {
				case "inetnum", "inet6num", "netrange":
					lo, hi = span(a.Value)
				case "source":
					source = a.Value
				case "geofeed":
					urls = append(urls, a.Value)
				case "remarks", "comment":
					urls = append(urls, refsFor(a.Value)...)
				}
			}
			for _, v := range urls {
				add(v, "RIPEstat mirror of network registration "+source, lo, hi)
			}
		}
	}
	if len(refs) == 0 {
		return rep
	}
	// Nested covering intervals sort narrowest first. Different URLs at equal scope remain ambiguous.
	sort.SliceStable(refs, func(i, j int) bool {
		a, _ := netip.ParseAddr(refs[i].Start)
		b, _ := netip.ParseAddr(refs[j].Start)
		x, _ := netip.ParseAddr(refs[i].End)
		y, _ := netip.ParseAddr(refs[j].End)
		if a != b {
			return a.Compare(b) > 0
		}
		return x.Compare(y) < 0
	})
	ref := refs[0]
	rep.Source = ref.Source
	rep.URL = ref.URL
	for _, v := range refs[1:] {
		if v.Start == ref.Start && v.End == ref.End && v.URL != ref.URL {
			rep.Result = "ambiguous references at same scope"
			return rep
		}
	}
	data := r.fetch(ctx, Probe{Name: "published operator geofeed", Kind: "geofeed", URL: ref.URL})
	rep.Evidence = append(rep.Evidence, data)
	rep.Digest = data.SHA256
	rep.Attempts = append(rep.Attempts, strconv.Itoa(data.Code)+" "+data.Detail)
	if data.Code != 200 || data.Truncated || data.Status == "NETWORK_ERROR" {
		rep.Result = "feed unavailable or incomplete"
		return rep
	}
	p, cc, err := feedRow(data.Raw, ip, ref)
	rep.FeedPrefix = p
	rep.FeedCountry = cc
	switch {
	case err != nil:
		rep.Result = err.Error()
	case cc == "":
		rep.Result = "no country in applicable feed rows"
	default:
		rep.Result = "registration-linked operator declaration; RPKI unverified"
	}
	return rep
}
func localIPof(e Evidence) string { h, _, _ := net.SplitHostPort(e.Local); return h }
