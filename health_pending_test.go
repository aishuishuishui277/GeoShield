package main

import (
	"context"
	"testing"
	"time"
)

func TestClientFailureDuringReviewCooldown(t *testing.T) {
	_, g, _ := groupedFixture(t)
	p := &HealthPolicy{}
	p.validate()
	g.runner.c.Sandbox.Health = p
	g.clientWake = make(chan string, 1)
	g.badClients = map[string]clientFailures{}
	g.clientResult("search", "native4", true)
	g.clientResult("search", "native4", true)
	h := newHealthLoop(*p)
	h.nextReview = time.Now().Add(30 * time.Millisecond)
	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()
	why, err := h.next(ctx, g, func(healthEvent) error { return nil })
	if err != nil || why != "repeated_client_dial_failure" {
		t.Fatal("persistent client failures dropped during review cooldown", why, err)
	}
}
