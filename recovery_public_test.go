package main

import (
	"context"
	"testing"
)

func TestPublicVisitsAndLimit(t *testing.T) {
	for _, stop := range []bool{false, true} {
		calls := 0
		out := publicVisits(context.Background(), func(_ context.Context, p Probe) Evidence {
			calls++
			if p.Body != "" || p.SecretEnv != "" || p.Method != "" {
				t.Fatal("unexpected authenticated or non-GET visit")
			}
			if stop && calls == 2 {
				return Evidence{Code: 429}
			}
			return Evidence{Code: 200}
		}, 0)
		want := len(japanPublicPages)
		if stop {
			want = 2
		}
		if len(out) != want || calls != want {
			t.Fatalf("visits %d, want %d", calls, want)
		}
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if len(publicVisits(ctx, nil, 0)) != 0 {
		t.Fatal("cancelled round sent a request")
	}
}
