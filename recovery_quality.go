package main

import (
	"regexp"
	"strconv"
	"strings"

	"golang.org/x/net/html"
)

// A login wall or a JavaScript-only score has no measurable quality value.
var iplarkQuality = regexp.MustCompile("IP\\s*评分\\s*[:：]?\\s*(\\d{1,3})\\s*/\\s*100\\b")

func visibleIPLarkScore(raw string) (int, bool) {
	root, err := html.Parse(strings.NewReader(raw))
	if err != nil {
		return 0, false
	}
	var text strings.Builder
	var walk func(*html.Node)
	walk = func(n *html.Node) {
		if n.Type == html.ElementNode && (n.Data == "script" || n.Data == "style" || n.Data == "template" || n.Data == "noscript") {
			return
		}
		if n.Type == html.TextNode {
			text.WriteString(n.Data)
			text.WriteByte(' ')
		}
		for c := n.FirstChild; c != nil; c = c.NextSibling {
			walk(c)
		}
	}
	walk(root)
	m := iplarkQuality.FindAllStringSubmatch(text.String(), 2)
	if len(m) != 1 {
		return 0, false
	}
	x, err := strconv.Atoi(m[0][1])
	return x, err == nil && x <= 100
}
