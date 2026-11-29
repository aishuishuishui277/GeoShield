package main

import (
	"encoding/json"
	"fmt"
	"net/netip"
	"os"

	"time"
)

// Outlet describes an already configured path. Family is the destination family,
// independent from the family used to reach a local or remote proxy.
type Outlet struct {
	ProxyPasswordFile                                       string `json:",omitempty"`
	ProxySocket                                             string `json:",omitempty"`
	Disabled                                                bool   `json:",omitempty"`
	Name, Role, Kind                                        string
	Family                                                  int
	Interface, Source, Proxy, ProxyEnv, ExpectedIP, Country string
}
type Probe struct {
	Fixture                                                                 bool   `json:",omitempty"`
	ClientIPPath                                                            string `json:",omitempty"`
	UserAgent                                                               string `json:",omitempty"`
	AcceptLanguage                                                          string `json:",omitempty"`
	Name, URL, Kind, Method, Body, Header, SecretEnv, SuccessPath, Contains string
}
type Config struct {
	Recovery                                                                        *RecoveryPolicy `json:",omitempty"`
	Sandbox                                                                         *SandboxPolicy  `json:",omitempty"`
	SuspectRounds, SuspectIntervalSeconds                                           int
	HistoryLimit                                                                    *int `json:",omitempty"`
	Outlets                                                                         []Outlet
	Probes                                                                          []Probe
	EchoBefore, EchoAfter                                                           string
	TimeoutSeconds, IntervalSeconds, ConfirmRounds, RecoveryRounds, RecoverySeconds int
	Metadata                                                                        bool
	GeofeedFile                                                                     string
}

func defaults() Config {
	return Config{
		Outlets:    []Outlet{{Name: "native4", Role: "native", Kind: "direct", Family: 4}, {Name: "native6", Role: "native", Kind: "direct", Family: 6}},
		EchoBefore: "https://api64.ipify.org", EchoAfter: "https://www.cloudflare.com/cdn-cgi/trace",
		SuspectRounds: 2, SuspectIntervalSeconds: 1800,
		TimeoutSeconds: 8, IntervalSeconds: 1800, ConfirmRounds: 2, RecoveryRounds: 2, RecoverySeconds: 900, Metadata: true,
		Probes: []Probe{
			{Name: "Search results", Kind: "search", URL: "https://www.google.com/search?q=RFC+8805&hl=en"},
			{Name: "YouTube country", Kind: "youtube-region", URL: "https://www.youtube.com/premium"},
			{Name: "Gemini web", Kind: "landing", URL: "https://gemini.google.com/app"},
			{Name: "AI Studio web", Kind: "landing", URL: "https://aistudio.google.com/"},
			{Name: "YouTube video metadata", Kind: "oembed", URL: "https://www.youtube.com/oembed?url=https%3A%2F%2Fwww.youtube.com%2Fwatch%3Fv%3DM7lc1UVf-VE&format=json"},
			{Name: "YouTube Music region page", Kind: "youtube-music", URL: "https://music.youtube.com/"},
			{Name: "Chrome Variations country", Kind: "variations-country", URL: "https://clientservices.googleapis.com/chrome-variations/seed?osname=linux&channel=stable"},
			{Name: "Cloudflare trace", Kind: "trace", URL: "https://www.cloudflare.com/cdn-cgi/trace"},
		}}
}
func configuration(path string) (Config, error) {
	c := defaults()
	if path != "" {
		b, e := os.ReadFile(path)
		if e != nil {
			return c, e
		}
		var lists struct{ Outlets, Probes json.RawMessage }
		if e = json.Unmarshal(b, &lists); e != nil {
			return c, e
		}
		if lists.Outlets != nil {
			c.Outlets = nil
		}
		if lists.Probes != nil {
			c.Probes = nil
		}
		if e = json.Unmarshal(b, &c); e != nil {
			return c, e
		}
	}
	if c.SuspectRounds < 1 || c.SuspectIntervalSeconds < 1 || c.TimeoutSeconds < 1 || c.IntervalSeconds < 1 || c.ConfirmRounds < 1 || c.RecoveryRounds < 1 || c.RecoverySeconds < 0 {
		return c, fmt.Errorf("invalid timing or observation counts")
	}
	if c.HistoryLimit != nil && *c.HistoryLimit < 0 {
		return c, fmt.Errorf("HistoryLimit must be nonnegative")
	}
	names := map[string]bool{}
	for _, o := range c.Outlets {
		if o.Name == "" || names[o.Name] {
			return c, fmt.Errorf("missing or duplicate outlet name %q", o.Name)
		}
		if o.Role != "native" && o.Role != "candidate" {
			return c, fmt.Errorf("outlet %q has unknown role", o.Name)
		}
		names[o.Name] = true
	}
	names = map[string]bool{}
	for _, p := range c.Probes {
		if p.Name == "" || names[p.Name] {
			return c, fmt.Errorf("missing or duplicate probe name %q", p.Name)
		}
		names[p.Name] = true
	}
	return c, nil
}
func (o Outlet) check() error {
	if o.Family != 4 && o.Family != 6 {
		return fmt.Errorf("destination family must be 4 or 6")
	}
	if o.Role != "native" && o.Role != "candidate" {
		return fmt.Errorf("unknown role")
	}
	switch o.Kind {
	case "direct", "wireguard", "warp", "vps", "socks5", "http":
	default:
		return fmt.Errorf("unknown outlet kind")
	}
	if (o.Kind == "wireguard" || o.Kind == "warp" || o.Kind == "vps") && o.Interface == "" && o.Source == "" && o.Proxy == "" && o.ProxyEnv == "" {
		return fmt.Errorf("specify the configured interface, source or proxy")
	}
	if o.ExpectedIP != "" {
		if _, e := netip.ParseAddr(o.ExpectedIP); e != nil {
			if _, e = netip.ParsePrefix(o.ExpectedIP); e != nil {
				return fmt.Errorf("invalid expected IP/prefix")
			}
		}
	}
	return nil
}
func (c Config) timeout() time.Duration { return time.Duration(c.TimeoutSeconds) * time.Second }
func family(ip netip.Addr) int {
	if ip.Unmap().Is4() {
		return 4
	}
	return 6
}
func expected(s string, ip netip.Addr) bool {
	if p, e := netip.ParsePrefix(s); e == nil {
		return p.Contains(ip)
	}
	a, err := netip.ParseAddr(s)
	return err == nil && a.Unmap() == ip
}
