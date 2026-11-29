package main

import (
	"context"
	"net/netip"
	"strings"
	"testing"
	"time"
)

func TestLiveProductConflictRechecksGroup(t *testing.T) {
	f, g, m := groupedFixture(t)
	f.countries["native4"] = "China"
	for round := 0; round < 2; round++ {
		if err := m.step(context.Background(), f.cycle(t, "test"), func(any) error { return nil }); err != nil {
			t.Fatal(err)
		}
		if round == 0 {
			eq(t, g.active("search"), "native4")
		}
	}
	eq(t, g.active("search"), "native6")
	eq(t, g.active("second search"), "native6")
}
func TestRegistrySubjectFamilyIndependentOfMaintenanceRoute(t *testing.T) {
	r := route{out: Outlet{Name: "maintenance4", Family: 4}, timeout: time.Second, lookup: func(context.Context, string, string) ([]netip.Addr, error) { return nil, nil }}
	m := registry(context.Background(), Config{}, r, "2606:4700:4700::1111")
	for _, e := range m.Evidence {
		if e.Name == "IANA RDAP bootstrap" {
			if !strings.HasSuffix(e.Endpoint, "ipv6.json") {
				t.Fatal(e.Endpoint)
			}
			return
		}
	}
	t.Fatal("bootstrap evidence absent")
}
