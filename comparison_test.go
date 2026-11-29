package main

import "testing"

func TestAvailableCandidateWithFailedSiblingFamily(t *testing.T) {
	s := Sample{Role: "candidate", Identity: "VERIFIED", IP: "2001:db8::8", Available: []string{"transaction"}}
	natives := map[string]Sample{"native4": {Identity: "VERIFIED", IP: "192.0.2.10"}, "native6": {Identity: "UNKNOWN"}}
	recommendation(&s, natives)
	eq(t, s.Recommended, []string{"transaction"})
	eq(t, s.ComparedNative, []string{"native4"})
	eq(t, s.UnverifiedNative, []string{"native6"})
}
