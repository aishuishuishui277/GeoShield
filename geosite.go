package main

import (
	_ "embed"
	"fmt"
	"regexp"
	"strings"
)

// googleText is the official flattened export, including all attribute groups.
//
//go:embed rules/google.txt
var googleText string

type domainList struct {
	full, suffix map[string]bool
	expressions  []*regexp.Regexp
}

func parseDomainList(text string) (domainList, error) {
	l := domainList{full: map[string]bool{}, suffix: map[string]bool{}}
	for i, line := range strings.Split(strings.TrimSpace(text), "\n") {
		rule, _, _ := strings.Cut(strings.TrimSpace(line), ":@")
		kind, value, found := strings.Cut(rule, ":")
		if !found || value == "" {
			return l, fmt.Errorf("invalid domain list entry on line %d", i+1)
		}
		switch kind {
		case "full":
			l.full[value] = true
		case "domain":
			l.suffix[value] = true
		case "regexp":
			re, err := regexp.Compile(value)
			if err != nil {
				return l, err
			}
			l.expressions = append(l.expressions, re)
		default:
			return l, fmt.Errorf("unsupported domain list entry %q on line %d", kind, i+1)
		}
	}
	return l, nil
}

var googleList, googleListError = parseDomainList(googleText)

func (l domainList) matches(host string) bool {
	if l.full[host] {
		return true
	}
	for part := host; part != ""; {
		if l.suffix[part] {
			return true
		}
		_, part, _ = strings.Cut(part, ".")
	}
	for _, re := range l.expressions {
		if re.MatchString(host) {
			return true
		}
	}
	return false
}
