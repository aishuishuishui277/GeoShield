package main

import (
	"encoding/json"
	"golang.org/x/net/html"
	"net/netip"
	"net/url"
	"regexp"
	"strings"
)

var ytRegion = regexp.MustCompile(`"INNERTUBE_CONTEXT_GL"\s*:\s*"([A-Z]{2})"`)
var countries = map[string]string{"United States": "US", "Japan": "JP", "China": "CN", "Hong Kong": "HK", "United Kingdom": "GB", "South Korea": "KR", "Taiwan": "TW", "Singapore": "SG", "Germany": "DE", "Canada": "CA", "France": "FR", "Australia": "AU", "India": "IN", "Netherlands": "NL", "Russia": "RU", "Malaysia": "MY", "Indonesia": "ID"}

func searchPage(body string) (country string, result bool) {
	root, e := html.Parse(strings.NewReader(body))
	if e != nil {
		return
	}
	var walk func(*html.Node, bool, bool, bool)
	evidence := ""
	ambiguous := false
	ipLabel := false
	walk = func(n *html.Node, footer, results, anchor bool) {
		if n.Type == html.ElementNode {
			if n.Data == "script" || n.Data == "style" {
				return
			}
			if n.Data == "footer" {
				footer = true
			}
			for _, a := range n.Attr {
				if a.Key == "id" {
					if a.Val == "foot" || a.Val == "footer" || a.Val == "fbar" {
						footer = true
					}
					if a.Val == "search" || a.Val == "rso" {
						results = true
					}
				}
				if n.Data == "a" && a.Key == "href" && a.Val != "" {
					anchor = true
				}
			}
			if results && anchor && n.Data == "h3" && n.FirstChild != nil {
				result = true
			}
		}
		if footer && n.Type == html.TextNode {
			s := strings.TrimSpace(n.Data)
			if cc := countries[s]; cc != "" {
				if evidence != "" && cc != evidence {
					ambiguous = true
				}
				evidence = cc
			}
			if strings.Contains(strings.ToLower(s), "from your internet address") {
				ipLabel = true
			}
		}
		for child := n.FirstChild; child != nil; child = child.NextSibling {
			walk(child, footer, results, anchor)
		}
	}
	walk(root, false, false, false)
	if ipLabel && !ambiguous {
		country = evidence
	}
	return
}
func traceField(raw, k string) string {
	for _, line := range strings.Split(raw, "\n") {
		if v, ok := strings.CutPrefix(line, k+"="); ok {
			return strings.TrimSpace(v)
		}
	}
	return ""
}
func echoIP(e Evidence) (netip.Addr, bool) {
	if e.Code != 200 || e.Status == "NETWORK_ERROR" {
		return netip.Addr{}, false
	}
	s := strings.TrimSpace(e.Raw)
	if v := traceField(s, "ip"); v != "" {
		s = v
	}
	ip, err := netip.ParseAddr(s)
	ip = ip.Unmap()
	return ip, err == nil && publicReflection(ip)
}
func classify(e *Evidence, p Probe) {
	raw := e.Raw
	// Status and explicit product errors take precedence over success assertions.
	switch {
	case e.Code == 429:
		e.Status = "RATE_LIMITED"
		return
	case e.Code >= 500:
		e.Status = "SERVICE_ERROR"
		return
	case e.Code == 401:
		e.Status = "AUTH_REQUIRED"
		return
	case e.Code >= 300 && e.Code < 400:
		u, _ := url.Parse(e.Location)
		if u != nil && u.Hostname() == "accounts.google.com" {
			e.Status = "AUTH_REQUIRED"
		} else {
			e.Detail = "redirect; see Location"
		}
		return
	}
	var obj map[string]any
	_ = json.Unmarshal([]byte(raw), &obj)
	msg := ""
	code := ""
	if v, ok := obj["error"].(map[string]any); ok {
		msg, _ = v["message"].(string)
		code, _ = v["status"].(string)
	}
	lower := strings.ToLower(msg)
	if strings.Contains(lower, "user location is not supported") || strings.Contains(lower, "not available in your country") {
		e.Status = "REGION_RESTRICTED"
		return
	}
	if code == "PERMISSION_DENIED" {
		e.Status = "PERMISSION_DENIED"
		return
	}
	if code == "UNAUTHENTICATED" {
		e.Status = "AUTH_REQUIRED"
		return
	}
	if code == "RESOURCE_EXHAUSTED" {
		e.Status = "RATE_LIMITED"
		return
	}
	if e.Code < 200 || e.Code >= 300 {
		e.Status = "HTTP_ERROR"
		return
	}
	switch p.Kind {
	case "echo":
		if _, ok := echoIP(*e); ok {
			e.Status = "OBSERVED"
			e.Detail = "public IP reflection"
		}
	case "search":
		cc, ok := searchPage(raw)
		e.Country = cc
		if ok {
			e.Status = "AVAILABLE"
			e.Detail = "linked result heading in search results"
		} else {
			e.Detail = "no recognizable search results"
			if strings.Contains(raw, "/httpservice/retry/enablejs") {
				e.Detail = "JavaScript required; search results unverified"
			}
		}
	case "youtube-region":
		codes := ytRegion.FindAllStringSubmatch(raw, -1)
		for _, s := range codes {
			if e.Country != "" && s[1] != e.Country {
				e.Country = ""
				e.Detail = "conflicting YouTube values"
				return
			}
			e.Country = s[1]
		}
		e.Detail = "product region signal only"
	case "trace":
		if ip, ok := echoIP(*e); ok && traceField(raw, "colo") != "" && traceField(raw, "h") != "" {
			e.TargetIP = ip.String()
			e.Status = "AVAILABLE"
			e.Detail = "Cloudflare trace transaction"
		}
	case "oembed":
		if obj["provider_name"] == "YouTube" && obj["type"] == "video" {
			if title, ok := obj["title"].(string); ok && title != "" {
				e.Status = "AVAILABLE"
				e.Detail = "video metadata read"
			}
		}
	case "custom":
		val := jsonField(obj, p.SuccessPath)
		if p.ClientIPPath != "" {
			rawIP, _ := jsonField(obj, p.ClientIPPath).(string)
			if ip, err := netip.ParseAddr(rawIP); err == nil {
				e.TargetIP = ip.Unmap().String()
			}
			e.PathEvidence = "target IP field missing or invalid"
		}
		if p.SuccessPath != "" {
			switch x := val.(type) {
			case string:
				if x != "" && (p.Contains == "" || strings.Contains(x, p.Contains)) {
					e.Status = "AVAILABLE"
				}
			case bool:
				if x && p.Contains == "" {
					e.Status = "AVAILABLE"
				}
			}
		} else if p.Contains != "" && strings.Contains(raw, p.Contains) {
			e.Status = "AVAILABLE"
		}
		if e.Status == "UNKNOWN" {
			e.Detail = "configured business assertion not established"
		}
	case "youtube-music":
		doc, err := html.Parse(strings.NewReader(raw))
		if err != nil {
			return
		}
		for n := range doc.Descendants() {
			if n.Type != html.ElementNode || n.Data != "title" || n.FirstChild == nil {
				continue
			}
			title := strings.TrimSpace(n.FirstChild.Data)
			switch {
			case title == "YouTube Music is not available in your area":
				e.Status = "REGION_RESTRICTED"
				e.Detail = title
			case title == "YouTube Music" && strings.Contains(raw, "WEB_REMIX") && strings.Contains(raw, "ytmusic-app"):
				e.Status = "AVAILABLE"
				e.Detail = "YouTube Music regional app page loaded; playback untested"
			default:
				e.Detail = "unrecognized Music page"
			}
			return
		}
	case "landing":
		e.Detail = "public page reachable; signed-in operation untested"
		doc, err := html.Parse(strings.NewReader(raw))
		if err == nil {
			for n := range doc.Descendants() {
				if n.Type != html.TextNode || n.Parent == nil {
					continue
				}
				switch n.Parent.Data {
				case "h1", "h2", "p", "div", "span":
					phrase := strings.ToLower(strings.TrimSpace(n.Data))
					if strings.HasPrefix(phrase, "gemini isn’t currently supported in your country") || strings.HasPrefix(phrase, "gemini isn't currently supported in your country") || phrase == "google ai studio is not available in your region" {
						e.Status = "REGION_RESTRICTED"
						e.Detail = "product region notice"
						return
					}
				}
			}
		}
	}
}

func jsonField(obj map[string]any, path string) any {
	var val any = obj
	for _, key := range strings.Split(path, ".") {
		if m, ok := val.(map[string]any); ok {
			val = m[key]
		} else if a, ok := val.([]any); ok && key == "0" && len(a) > 0 {
			val = a[0]
		} else {
			val = nil
		}
	}
	return val
}
