package main

import "testing"

func TestGoogleProfile(t *testing.T) {
	if googleListError != nil {
		t.Fatal(googleListError)
	}
	policy := ClientPolicy{Domains: map[string]string{"geosite:google": "group"}}
	for _, host := range []string{"www.google.co.uk", "www.google.com.hk", "gemini.google.com", "aistudio.google.com", "generativelanguage.googleapis.com", "accounts.google.com", "mail.google.com", "gmail.com", "play.google.com", "drive.google.com", "maps.google.com", "www.gstatic.com", "www.youtube.com", "music.youtube.com", "i.ytimg.com", "rr2---sn-test.googlevideo.com", "docs.google", "www.google.cn"} {
		if policy.operation(host) != "group" {
			t.Error("missing Google rule", host)
		}
	}
	for _, host := range []string{"github.com", "api.github.com", "chatgpt.com", "api.deepseek.com", "notgoogle.com", "accounts.google.com.example.org", "my-google.example"} {
		if policy.operation(host) != "" {
			t.Error("unexpected Google rule", host)
		}
	}
	policy.Domains["*.google.com"] = "other"
	policy.Domains["*.mail.google.com"] = "mail"
	policy.Domains["home.mail.google.com"] = "@native"
	if policy.operation("home.mail.google.com") != "" || policy.operation("x.mail.google.com") != "mail" || policy.operation("y.google.com") != "other" {
		t.Fatal("rule precedence")
	}
	sample, err := parseDomainList("full:one.test:@cn\ndomain:zone.test:@cn\nregexp:^v[0-9]+\\.test$")
	if err != nil || !sample.matches("one.test") || sample.matches("x.one.test") || !sample.matches("a.zone.test") || !sample.matches("v2.test") || sample.matches("av2.test") {
		t.Fatal("upstream rule semantics", err)
	}
	if _, err = parseDomainList("unknown:needle"); err == nil {
		t.Fatal("unsupported rule was accepted")
	}
}
