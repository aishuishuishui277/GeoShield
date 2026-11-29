package main

import (
	"bytes"
	"compress/gzip"
	"encoding/json"
	"fmt"
	"io"
	"time"
)

type lastSample struct {
	Started                                                  time.Time
	Key, Row                                                 []byte
	IP, Prefix, RegisteredCountry, FeedCountry, TraceCountry string
}

func (s *Sample) changes(from lastSample) {
	if from.Started.IsZero() {
		return
	}
	fields := []struct{ name, previous, current string }{{"public IP", from.IP, s.IP}, {"BGP prefix", from.Prefix, s.Metadata.Prefix}, {"registration country", from.RegisteredCountry, s.Metadata.RegisteredCountry}, {"geofeed", from.FeedCountry, s.Metadata.FeedCountry}, {"trace country", from.TraceCountry, s.Metadata.TraceCountry}}
	for _, v := range fields {
		if v.previous != "" && v.current != "" && v.previous != v.current {
			s.Changes = append(s.Changes, fmt.Sprintf("%s: %s -> %s", v.name, v.previous, v.current))
		}
	}
}
func encodeSample(s *Sample) ([]byte, error) {
	var b bytes.Buffer
	z := gzip.NewWriter(&b)
	if err := json.NewEncoder(z).Encode(s); err != nil {
		return nil, err
	}
	if err := z.Close(); err != nil {
		return nil, err
	}
	return b.Bytes(), nil
}
func decodeSample(b []byte, s *Sample) error {
	if !bytes.HasPrefix(b, []byte{0x1f, 0x8b}) {
		return json.Unmarshal(b, s)
	}
	z, e := gzip.NewReader(bytes.NewReader(b))
	if e != nil {
		return e
	}
	defer z.Close()
	contents, e := io.ReadAll(z)
	if e != nil {
		return e
	}
	return json.Unmarshal(contents, s)
}
