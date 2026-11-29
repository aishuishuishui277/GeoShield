package main

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"math/big"
	"net"
	"net/http"
	"net/netip"
	"os"
	"testing"
	"time"
)

func TestHTTPSGeofeedReferralReplay(t *testing.T) {
	if os.Getenv("GEOSHIELD_FEED_REPLAY") != "1" {
		t.Skip("run inside prepared isolated Linux namespace with loopback alias")
	}
	l, e := net.Listen("tcp4", "1.1.1.1:443")
	if e != nil {
		t.Fatal(e)
	}
	defer l.Close()
	key, priv, e := ed25519.GenerateKey(rand.Reader)
	if e != nil {
		t.Fatal(e)
	}
	cert := x509.Certificate{SerialNumber: big.NewInt(1), DNSNames: []string{"stat.ripe.net", "data.iana.org", "registry.test", "delegate.test", "feed.test"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	der, e := x509.CreateCertificate(rand.Reader, &cert, &cert, key, priv)
	if e != nil {
		t.Fatal(e)
	}
	root, _ := x509.ParseCertificate(der)
	trust := x509.NewCertPool()
	trust.AddCert(root)
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.Host {
		case "stat.ripe.net":
			fmt.Fprint(w, "{}")
		case "data.iana.org":
			fmt.Fprint(w, `{"services":[[["8.0.0.0/8"],["https://registry.test"]]]}`)
		case "registry.test":
			http.Redirect(w, r, "https://delegate.test/ip/8.8.8.8", 303)
		case "delegate.test":
			fmt.Fprint(w, `{"startAddress":"8.8.8.0","endAddress":"8.8.8.255","country":"US","links":[{"rel":"geofeed","href":"https://feed.test/feed.csv"}]}`)
		case "feed.test":
			fmt.Fprint(w, "8.0.0.0/8,GB\n8.8.8.0/24,US\n8.8.8.0/25,JP\n")
		}
	})
	server := &http.Server{Handler: handler}
	defer server.Close()
	go server.Serve(tls.NewListener(l, &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: priv}}}))
	w, o, _ := replayTask(t)
	w.routeFor = func(o Outlet) route {
		return route{out: o, timeout: 2 * time.Second, tlsConfig: &tls.Config{RootCAs: trust}, lookup: func(context.Context, string, string) ([]netip.Addr, error) {
			return []netip.Addr{netip.MustParseAddr("1.1.1.1")}, nil
		}}
	}
	a := w.authority(context.Background(), o, "8.8.8.8")
	if a.FeedCountry != "JP" || a.FeedPrefix != "8.8.8.0/25" || a.RegisteredCountry != "US" {
		t.Fatalf("result %s prefix %s country %s registered %s", a.Result, a.FeedPrefix, a.FeedCountry, a.RegisteredCountry)
	}
	t.Log("TLS certificate verified, registry 303 delegation, covering range checked, CSV longest prefix JP; registered US kept separate")
}
