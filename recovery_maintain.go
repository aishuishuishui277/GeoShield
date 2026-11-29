package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"math/rand/v2"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"time"
)

// MaintenancePolicy configures periodic native-bound active maintenance.
// All fields are optional; zero/nil values fall back to target-country defaults.
type MaintenancePolicy struct {
	Enabled          bool     `json:",omitempty"`
	IntervalSeconds  int      `json:",omitempty"`
	JitterSeconds    int      `json:",omitempty"`
	StepMinSeconds   int      `json:",omitempty"`
	StepMaxSeconds   int      `json:",omitempty"`
	LockFile         string   `json:",omitempty"`
	GoogleEnabled    *bool    `json:",omitempty"`
	TrustEnabled     *bool    `json:",omitempty"`
	GoogleWeight     int      `json:",omitempty"`
	GoogleMinActions int      `json:",omitempty"`
	GoogleMaxActions int      `json:",omitempty"`
	TrustMinActions  int      `json:",omitempty"`
	TrustMaxActions  int      `json:",omitempty"`
	CenterLat        *float64 `json:",omitempty"`
	CenterLon        *float64 `json:",omitempty"`
	CoordJitterDeg   float64  `json:",omitempty"`
	Locale           string   `json:",omitempty"`
	Language         string   `json:",omitempty"`
	FollowRedirects  *bool    `json:",omitempty"`
	MaxRedirects     int      `json:",omitempty"`
	RotateUserAgent  *bool    `json:",omitempty"`
	GoogleQueries    []string `json:",omitempty"`
	TrustURLs        []string `json:",omitempty"`
}

type resolvedMaintenance struct {
	IntervalSeconds  int
	JitterSeconds    int
	StepMinSeconds   int
	StepMaxSeconds   int
	LockFile         string
	GoogleEnabled    bool
	TrustEnabled     bool
	GoogleWeight     int
	GoogleMinActions int
	GoogleMaxActions int
	TrustMinActions  int
	TrustMaxActions  int
	CenterLat        float64
	CenterLon        float64
	CoordJitterDeg   float64
	Locale           string
	Language         string
	GoogleHome       string
	FollowRedirects  bool
	MaxRedirects     int
	RotateUserAgent  bool
	GoogleQueries    []string
	TrustURLs        []string
}

type regionDefaults struct {
	Lat        float64
	Lon        float64
	Language   string
	Locale     string
	GoogleHome string
	Queries    []string
	TrustURLs  []string
}

var maintenanceRegions = map[string]regionDefaults{
	"JP": {
		Lat:        35.681236,
		Lon:        139.767125,
		Language:   "ja",
		Locale:     "ja-JP,ja;q=0.9,en-US;q=0.8,en;q=0.7",
		GoogleHome: "https://www.google.co.jp/",
		Queries: []string{
			"東京 天気",
			"東京駅 乗り換え",
			"新宿 ランチ",
			"渋谷 カフェ",
			"山手線 運行状況",
			"羽田空港 フライト",
			"日本の祝日",
			"秋葉原 家電",
			"銀座 レストラン",
			"横浜 観光",
		},
		TrustURLs: []string{
			"https://ja.wikipedia.org/wiki/%E6%9D%B1%E4%BA%AC%E9%A7%85",
			"https://www.nhk.or.jp/",
			"https://www.cloudflare.com/",
			"https://github.com/",
			"https://www.mozilla.org/ja/",
			"https://www.apple.com/jp/",
			"https://www.iana.org/",
			"https://www.rfc-editor.org/",
		},
	},
	"US": {
		Lat:        34.052235,
		Lon:        -118.243683,
		Language:   "en",
		Locale:     "en-US,en;q=0.9",
		GoogleHome: "https://www.google.com/",
		Queries: []string{
			"Los Angeles weather",
			"LAX flight status",
			"coffee shops near downtown LA",
			"US federal holidays",
			"Pacific time now",
			"Santa Monica pier hours",
		},
		TrustURLs: []string{
			"https://en.wikipedia.org/wiki/Los_Angeles",
			"https://www.cloudflare.com/",
			"https://github.com/",
			"https://www.mozilla.org/en-US/",
			"https://www.apple.com/",
			"https://www.iana.org/",
			"https://www.rfc-editor.org/",
		},
	},
	"SG": {
		Lat:        1.290270,
		Lon:        103.851959,
		Language:   "en",
		Locale:     "en-SG,en;q=0.9",
		GoogleHome: "https://www.google.com.sg/",
		Queries: []string{
			"Singapore weather",
			"Changi airport arrivals",
			"MRT map Singapore",
			"Singapore public holidays",
			"Orchard Road dining",
			"Marina Bay events",
		},
	},
	"HK": {
		Lat:        22.319304,
		Lon:        114.169361,
		Language:   "zh-HK",
		Locale:     "zh-HK,zh;q=0.9,en-HK;q=0.8,en;q=0.7",
		GoogleHome: "https://www.google.com.hk/",
		Queries: []string{
			"香港 天氣",
			"港鐵 路線圖",
			"香港機場 航班",
			"中環 餐廳",
			"香港公眾假期",
			"尖沙咀 交通",
		},
	},
	"TW": {
		Lat:        25.032969,
		Lon:        121.565418,
		Language:   "zh-TW",
		Locale:     "zh-TW,zh;q=0.9,en;q=0.7",
		GoogleHome: "https://www.google.com.tw/",
		Queries: []string{
			"台北 天氣",
			"台北捷運 路線",
			"桃園機場 航班",
			"台灣 國定假日",
			"信義區 美食",
			"高鐵 時刻表",
		},
	},
	"KR": {
		Lat:        37.566536,
		Lon:        126.977966,
		Language:   "ko",
		Locale:     "ko-KR,ko;q=0.9,en-US;q=0.8,en;q=0.7",
		GoogleHome: "https://www.google.co.kr/",
		Queries: []string{
			"서울 날씨",
			"서울역 지하철",
			"인천공항 항공편",
			"강남 맛집",
			"대한민국 공휴일",
			"명동 카페",
		},
	},
	"GB": {
		Lat:        51.507351,
		Lon:        -0.127758,
		Language:   "en",
		Locale:     "en-GB,en;q=0.9",
		GoogleHome: "https://www.google.co.uk/",
		Queries: []string{
			"London weather",
			"London Underground status",
			"Heathrow arrivals",
			"UK bank holidays",
			"Westminster restaurants",
			"BBC headlines",
		},
	},
	"DE": {
		Lat:        50.110924,
		Lon:        8.682127,
		Language:   "de",
		Locale:     "de-DE,de;q=0.9,en;q=0.7",
		GoogleHome: "https://www.google.de/",
		Queries: []string{
			"Frankfurt Wetter",
			"Frankfurt Hauptbahnhof Abfahrt",
			"Flughafen Frankfurt Ankünfte",
			"Feiertage Deutschland",
			"Bahn Verbindung",
			"Nachrichten heute",
		},
	},
}

var defaultGlobalTrustURLs = []string{
	"https://www.wikipedia.org/",
	"https://www.cloudflare.com/",
	"https://github.com/",
	"https://www.mozilla.org/",
	"https://www.apple.com/",
	"https://www.iana.org/",
	"https://www.rfc-editor.org/",
	"https://www.kernel.org/",
}

// Rotating browser/device UAs used exclusively for activity visits.
// Post-activity regional probes remain isolated and never use these UAs.
var activityUserAgents = []string{
	"Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36",
	"Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36",
	"Mozilla/5.0 (Macintosh; Intel Mac OS X 14_7_1) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.1 Safari/605.1.15",
	"Mozilla/5.0 (Linux; Android 14; Pixel 8) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.6778.104 Mobile Safari/537.36",
	"Mozilla/5.0 (iPhone; CPU iPhone OS 18_1 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.1 Mobile/15E148 Safari/604.1",
	"Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36",
}

var errMaintainLockBusy = errors.New("maintenance lock is held by another process")

func validateMaintenancePolicy(m *MaintenancePolicy) error {
	if m == nil {
		return nil
	}
	if m.IntervalSeconds < 0 || m.JitterSeconds < 0 || m.StepMinSeconds < 0 || m.StepMaxSeconds < 0 {
		return errors.New("maintenance timing values must be nonnegative")
	}
	if m.IntervalSeconds > 0 && m.IntervalSeconds < 60 {
		return errors.New("maintenance IntervalSeconds must be at least 60")
	}
	if m.StepMinSeconds > 0 && m.StepMaxSeconds > 0 && m.StepMinSeconds > m.StepMaxSeconds {
		return errors.New("maintenance StepMinSeconds exceeds StepMaxSeconds")
	}
	if m.GoogleWeight < 0 || m.GoogleWeight > 100 {
		return errors.New("maintenance GoogleWeight must be 0..100")
	}
	if m.GoogleMinActions < 0 || m.GoogleMaxActions < 0 || (m.GoogleMaxActions > 0 && m.GoogleMinActions > m.GoogleMaxActions) {
		return errors.New("invalid maintenance Google action bounds")
	}
	if m.TrustMinActions < 0 || m.TrustMaxActions < 0 || (m.TrustMaxActions > 0 && m.TrustMinActions > m.TrustMaxActions) {
		return errors.New("invalid maintenance Trust action bounds")
	}
	if m.CenterLat != nil && (*m.CenterLat < -90 || *m.CenterLat > 90) {
		return errors.New("maintenance CenterLat out of range")
	}
	if m.CenterLon != nil && (*m.CenterLon < -180 || *m.CenterLon > 180) {
		return errors.New("maintenance CenterLon out of range")
	}
	if m.CoordJitterDeg < 0 || m.CoordJitterDeg > 0.5 {
		return errors.New("maintenance CoordJitterDeg must be 0..0.5")
	}
	if m.MaxRedirects < 0 || m.MaxRedirects > 5 {
		return errors.New("maintenance MaxRedirects must be 0..5")
	}
	for _, raw := range m.TrustURLs {
		u, err := url.Parse(raw)
		if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Hostname() == "" || u.User != nil {
			return fmt.Errorf("invalid maintenance TrustURL %q", raw)
		}
	}
	return nil
}

func resolveMaintenancePolicy(m *MaintenancePolicy, target, dbPath string) resolvedMaintenance {
	cc := strings.ToUpper(strings.TrimSpace(target))
	reg, ok := maintenanceRegions[cc]
	if !ok {
		reg = regionDefaults{
			Lat:        35.681236,
			Lon:        139.767125,
			Language:   "en",
			Locale:     "en-US,en;q=0.9",
			GoogleHome: "https://www.google.com/",
			Queries: []string{
				"local weather today",
				"public holidays",
				"airport arrivals",
				"city transit map",
				"top local news",
			},
			TrustURLs: defaultGlobalTrustURLs,
		}
	}
	trust := reg.TrustURLs
	if len(trust) == 0 {
		trust = defaultGlobalTrustURLs
	}
	cfg := resolvedMaintenance{
		IntervalSeconds:  1200,
		JitterSeconds:    180,
		StepMinSeconds:   3,
		StepMaxSeconds:   8,
		LockFile:         dbPath + ".maintain.lock",
		GoogleEnabled:    true,
		TrustEnabled:     true,
		GoogleWeight:     70,
		GoogleMinActions: 5,
		GoogleMaxActions: 8,
		TrustMinActions:  3,
		TrustMaxActions:  6,
		CenterLat:        reg.Lat,
		CenterLon:        reg.Lon,
		CoordJitterDeg:   0.04,
		Locale:           reg.Locale,
		Language:         reg.Language,
		GoogleHome:       reg.GoogleHome,
		FollowRedirects:  true,
		MaxRedirects:     3,
		RotateUserAgent:  true,
		GoogleQueries:    append([]string(nil), reg.Queries...),
		TrustURLs:        append([]string(nil), trust...),
	}
	if m == nil {
		return cfg
	}
	if m.IntervalSeconds > 0 {
		cfg.IntervalSeconds = m.IntervalSeconds
	}
	if m.JitterSeconds > 0 {
		cfg.JitterSeconds = m.JitterSeconds
	}
	if m.StepMinSeconds > 0 {
		cfg.StepMinSeconds = m.StepMinSeconds
	}
	if m.StepMaxSeconds > 0 {
		cfg.StepMaxSeconds = m.StepMaxSeconds
	}
	if cfg.StepMinSeconds > cfg.StepMaxSeconds {
		cfg.StepMaxSeconds = cfg.StepMinSeconds
	}
	if m.LockFile != "" {
		cfg.LockFile = m.LockFile
	}
	if m.GoogleEnabled != nil {
		cfg.GoogleEnabled = *m.GoogleEnabled
	}
	if m.TrustEnabled != nil {
		cfg.TrustEnabled = *m.TrustEnabled
	}
	if m.GoogleWeight > 0 {
		cfg.GoogleWeight = m.GoogleWeight
	}
	if m.GoogleMinActions > 0 {
		cfg.GoogleMinActions = m.GoogleMinActions
	}
	if m.GoogleMaxActions > 0 {
		cfg.GoogleMaxActions = m.GoogleMaxActions
	}
	if cfg.GoogleMinActions > cfg.GoogleMaxActions {
		cfg.GoogleMaxActions = cfg.GoogleMinActions
	}
	if m.TrustMinActions > 0 {
		cfg.TrustMinActions = m.TrustMinActions
	}
	if m.TrustMaxActions > 0 {
		cfg.TrustMaxActions = m.TrustMaxActions
	}
	if cfg.TrustMinActions > cfg.TrustMaxActions {
		cfg.TrustMaxActions = cfg.TrustMinActions
	}
	if m.CenterLat != nil {
		cfg.CenterLat = *m.CenterLat
	}
	if m.CenterLon != nil {
		cfg.CenterLon = *m.CenterLon
	}
	if m.CoordJitterDeg > 0 {
		cfg.CoordJitterDeg = m.CoordJitterDeg
	}
	if m.Locale != "" {
		cfg.Locale = m.Locale
	}
	if m.Language != "" {
		cfg.Language = m.Language
	}
	if m.FollowRedirects != nil {
		cfg.FollowRedirects = *m.FollowRedirects
	}
	if m.MaxRedirects > 0 {
		cfg.MaxRedirects = m.MaxRedirects
	}
	if m.RotateUserAgent != nil {
		cfg.RotateUserAgent = *m.RotateUserAgent
	}
	if len(m.GoogleQueries) > 0 {
		cfg.GoogleQueries = append([]string(nil), m.GoogleQueries...)
	}
	if len(m.TrustURLs) > 0 {
		cfg.TrustURLs = append([]string(nil), m.TrustURLs...)
	}
	return cfg
}

func jitterCoord(center, jitter, minVal, maxVal float64, rng *rand.Rand) float64 {
	if jitter <= 0 {
		return center
	}
	offset := (rng.Float64()*2 - 1) * jitter
	v := center + offset
	if v < minVal {
		v = minVal
	}
	if v > maxVal {
		v = maxVal
	}
	return math.Round(v*1e6) / 1e6
}

func selectMaintenanceModule(cfg resolvedMaintenance, forced string, rng *rand.Rand) (string, error) {
	switch strings.ToLower(strings.TrimSpace(forced)) {
	case "google":
		return "google", nil
	case "trust":
		return "trust", nil
	case "", "auto":
		if cfg.GoogleEnabled && cfg.TrustEnabled {
			if rng.IntN(100) < cfg.GoogleWeight {
				return "google", nil
			}
			return "trust", nil
		}
		if cfg.GoogleEnabled {
			return "google", nil
		}
		if cfg.TrustEnabled {
			return "trust", nil
		}
		return "", errors.New("both google and trust maintenance modules are disabled")
	default:
		return "", fmt.Errorf("unknown maintenance module %q (use auto, google, or trust)", forced)
	}
}

func buildGoogleActions(cfg resolvedMaintenance, target string, rng *rand.Rand) []Probe {
	cc := strings.ToUpper(strings.TrimSpace(target))
	ccLower := strings.ToLower(cc)
	if cc == "" {
		cc = "JP"
		ccLower = "jp"
	}
	span := cfg.GoogleMaxActions - cfg.GoogleMinActions + 1
	if span < 1 {
		span = 1
	}
	count := cfg.GoogleMinActions + rng.IntN(span)
	if count < 1 {
		count = 1
	}

	ua := ""
	if cfg.RotateUserAgent && len(activityUserAgents) > 0 {
		ua = activityUserAgents[rng.IntN(len(activityUserAgents))]
	}
	makeMapsProbe := func(idx int) Probe {
		lat := jitterCoord(cfg.CenterLat, cfg.CoordJitterDeg, -89.9, 89.9, rng)
		lon := jitterCoord(cfg.CenterLon, cfg.CoordJitterDeg, -179.9, 179.9, rng)
		q := url.Values{}
		q.Set("api", "1")
		q.Set("query", fmt.Sprintf("%.6f,%.6f", lat, lon))
		if cfg.Language != "" {
			q.Set("hl", cfg.Language)
		}
		return Probe{
			Name:           fmt.Sprintf("google-maps-%d", idx),
			Kind:           "landing",
			URL:            "https://www.google.com/maps/search/?" + q.Encode(),
			UserAgent:      ua,
			AcceptLanguage: cfg.Locale,
		}
	}

	newsQ := url.Values{}
	newsQ.Set("hl", cfg.Language)
	newsQ.Set("gl", cc)
	newsQ.Set("ceid", cc+":"+cfg.Language)

	actions := []Probe{
		makeMapsProbe(1),
		{
			Name:           "google-news",
			Kind:           "landing",
			URL:            "https://news.google.com/home?" + newsQ.Encode(),
			UserAgent:      ua,
			AcceptLanguage: cfg.Locale,
		},
		{
			Name:           "google-connectivity",
			Kind:           "landing",
			URL:            "https://connectivitycheck.gstatic.com/generate_204",
			UserAgent:      ua,
			AcceptLanguage: cfg.Locale,
		},
		{
			Name:           "google-home",
			Kind:           "landing",
			URL:            cfg.GoogleHome,
			UserAgent:      ua,
			AcceptLanguage: cfg.Locale,
		},
	}

	if count >= 7 {
		actions = append(actions, makeMapsProbe(2))
	}

	queries := append([]string(nil), cfg.GoogleQueries...)
	rng.Shuffle(len(queries), func(i, j int) { queries[i], queries[j] = queries[j], queries[i] })
	searchIdx := 1
	for _, query := range queries {
		if len(actions) >= count {
			break
		}
		sq := url.Values{}
		sq.Set("q", query)
		sq.Set("hl", cfg.Language)
		sq.Set("gl", ccLower)
		actions = append(actions, Probe{
			Name:           fmt.Sprintf("google-search-%d", searchIdx),
			Kind:           "landing",
			URL:            "https://www.google.com/search?" + sq.Encode(),
			UserAgent:      ua,
			AcceptLanguage: cfg.Locale,
		})
		searchIdx++
	}

	if len(actions) < count {
		actions = append(actions, Probe{
			Name:           "google-about",
			Kind:           "landing",
			URL:            "https://about.google/",
			UserAgent:      ua,
			AcceptLanguage: cfg.Locale,
		})
	}
	if len(actions) > count {
		actions = actions[:count]
	}
	rng.Shuffle(len(actions), func(i, j int) { actions[i], actions[j] = actions[j], actions[i] })
	return actions
}

func buildTrustActions(cfg resolvedMaintenance, rng *rand.Rand) []Probe {
	pool := append([]string(nil), cfg.TrustURLs...)
	if len(pool) == 0 {
		pool = append([]string(nil), defaultGlobalTrustURLs...)
	}
	rng.Shuffle(len(pool), func(i, j int) { pool[i], pool[j] = pool[j], pool[i] })

	span := cfg.TrustMaxActions - cfg.TrustMinActions + 1
	if span < 1 {
		span = 1
	}
	count := cfg.TrustMinActions + rng.IntN(span)
	if count > len(pool) {
		count = len(pool)
	}
	if count < 1 {
		count = 1
	}

	ua := ""
	if cfg.RotateUserAgent && len(activityUserAgents) > 0 {
		ua = activityUserAgents[rng.IntN(len(activityUserAgents))]
	}
	actions := make([]Probe, 0, count)
	for i := 0; i < count; i++ {
		actions = append(actions, Probe{
			Name:           fmt.Sprintf("trust-%d", i+1),
			Kind:           "landing",
			URL:            pool[i],
			UserAgent:      ua,
			AcceptLanguage: cfg.Locale,
		})
	}
	return actions
}

func isRedirectCode(code int) bool {
	switch code {
	case 301, 302, 303, 307, 308:
		return true
	default:
		return false
	}
}

func hasChallengeSignal(raw string) bool {
	lower := strings.ToLower(raw)
	return strings.Contains(lower, "our systems have detected unusual traffic") ||
		strings.Contains(lower, "unusual traffic from your computer network") ||
		strings.Contains(lower, "verify you are human")
}

// fetchActivityWithRedirects follows HTTP redirects strictly on the same bound fetch closure.
func fetchActivityWithRedirects(ctx context.Context, fetch func(context.Context, Probe) Evidence, p Probe, follow bool, maxHops int) (Evidence, int) {
	cur := p
	hops := 0
	var last Evidence
	anyWritten := false
	for {
		ev := fetch(ctx, cur)
		if ev.Stages["request_write"] == "complete" {
			anyWritten = true
		}
		last = ev
		if !follow || hops >= maxHops || !isRedirectCode(ev.Code) || ev.RawLocation == "" {
			break
		}
		base, err := url.Parse(cur.URL)
		if err != nil {
			break
		}
		next, err := base.Parse(ev.RawLocation)
		if err != nil || (next.Scheme != "https" && next.Scheme != "http") || next.Hostname() == "" || next.User != nil {
			break
		}
		if strings.EqualFold(next.Hostname(), "accounts.google.com") {
			break
		}
		cur.URL = next.String()
		hops++
	}
	if anyWritten && last.Stages != nil && last.Stages["request_write"] != "complete" {
		last.Stages["request_write"] = "complete"
	}
	return last, hops
}

type maintenanceRoundOptions struct {
	Module     string
	StepSleep  func(context.Context, time.Duration) error
	RNG        *rand.Rand
	Now        func() time.Time
	Override   *resolvedMaintenance
	MaxActions int
}

type maintenanceProbeSummary struct {
	VariationsCountry    string `json:"variations_country,omitempty"`
	YouTubeMusicStatus   string `json:"youtube_music_status,omitempty"`
	YouTubeRegionCountry string `json:"youtube_region_country,omitempty"`
	TargetMatched        bool   `json:"target_matched"`
}

func defaultSleep(ctx context.Context, d time.Duration) error {
	if d <= 0 {
		return nil
	}
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}

func acquireMaintainLock(path string) (*os.File, error) {
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		return nil, err
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR, 0600)
	if err != nil {
		return nil, err
	}
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		f.Close()
		if errors.Is(err, syscall.EWOULDBLOCK) || errors.Is(err, syscall.EAGAIN) {
			return nil, errMaintainLockBusy
		}
		return nil, err
	}
	_ = f.Truncate(0)
	_, _ = fmt.Fprintf(f, "%d\n", os.Getpid())
	return f, nil
}

func releaseMaintainLock(f *os.File) {
	if f == nil {
		return
	}
	_ = syscall.Flock(int(f.Fd()), syscall.LOCK_UN)
	_ = f.Close()
}

func (w *recWorker) maintainRound(ctx context.Context, task recoveryTask, opts maintenanceRoundOptions, out io.Writer) error {
	if task.Incidents == 0 || task.Node != w.p.Node || task.State == "PAUSED" || task.State == "RECOVERED" {
		return errors.New("requires active abnormal native task")
	}
	if task.PausedExperiments["B"] {
		return errors.New("maintenance experiment B is paused for this task")
	}
	rng := opts.RNG
	if rng == nil {
		rng = rand.New(rand.NewPCG(rand.Uint64(), rand.Uint64()))
	}
	sleepFn := opts.StepSleep
	if sleepFn == nil {
		sleepFn = defaultSleep
	}
	nowFn := opts.Now
	if nowFn == nil {
		nowFn = func() time.Time { return time.Now().UTC() }
	}
	cfg := resolveMaintenancePolicy(w.p.Maintenance, task.Target, w.db)
	if opts.Override != nil {
		cfg = *opts.Override
	}
	module, err := selectMaintenanceModule(cfg, opts.Module, rng)
	if err != nil {
		return err
	}

	for _, o := range w.c.Outlets {
		if !nativeOutlet(o) || o.ProxySocket != "" || o.ProxyPasswordFile != "" || o.Name != task.Outlet || o.Family != task.Family || o.Source != task.Source || o.Interface != task.Interface || !sameAddr(o.ExpectedIP, task.IP) {
			continue
		}
		r := w.routeFor(o)
		started := nowFn()
		sample := Sample{Started: started, Role: o.Role, Kind: o.Kind, Outlet: o.Name, Family: o.Family, Source: o.Source, Interface: o.Interface, ExpectedIP: o.ExpectedIP}

		first := r.fetch(ctx, Probe{Name: "echo-before", Kind: "echo", URL: w.c.EchoBefore})
		sample.Evidence = append(sample.Evidence, first)
		reflected, ok := echoIP(first)
		local, _, localErr := net.SplitHostPort(first.Local)

		var planned []Probe
		if module == "google" {
			planned = buildGoogleActions(cfg, task.Target, rng)
		} else {
			planned = buildTrustActions(cfg, rng)
		}
		if opts.MaxActions > 0 && len(planned) > opts.MaxActions {
			planned = planned[:opts.MaxActions]
		}

		actionCount := 0
		actionsOK := 0
		rateLimited := false
		challengeDetected := false
		hopCounts := map[int]int{}

		if ok && localErr == nil && sameAddr(local, o.Source) && sameAddr(reflected.String(), task.IP) {
			for i, act := range planned {
				if i > 0 {
					stepSpan := cfg.StepMaxSeconds - cfg.StepMinSeconds + 1
					if stepSpan < 1 {
						stepSpan = 1
					}
					wait := time.Duration(cfg.StepMinSeconds+rng.IntN(stepSpan)) * time.Second
					if err := sleepFn(ctx, wait); err != nil {
						break
					}
				}
				if ctx.Err() != nil {
					break
				}
				ev, hops := fetchActivityWithRedirects(ctx, r.fetch, act, cfg.FollowRedirects, cfg.MaxRedirects)
				idx := len(sample.Evidence)
				sample.Evidence = append(sample.Evidence, ev)
				hopCounts[idx] = hops
				actionCount++
				if ev.Code >= 200 && ev.Code < 400 {
					actionsOK++
				}
				if ev.Code == 429 {
					rateLimited = true
				}
				if hasChallengeSignal(ev.Raw) {
					challengeDetected = true
				}
				if rateLimited || challengeDetected {
					break
				}
			}

			// Isolated post-activity regional probes: clean headers, no activity UA leakage.
			for _, p := range w.c.Probes {
				if p.Fixture || p.SecretEnv != "" || p.Body != "" || (p.Method != "" && p.Method != "GET") {
					continue
				}
				if p.Kind == "variations-country" || p.Kind == "youtube-music" || p.Kind == "youtube-region" {
					cleanProbe := p
					cleanProbe.UserAgent = ""
					cleanProbe.AcceptLanguage = ""
					sample.Evidence = append(sample.Evidence, r.fetch(ctx, cleanProbe))
				}
			}

			last := r.fetch(ctx, Probe{Name: "echo-after", Kind: "echo", URL: w.c.EchoAfter})
			sample.Evidence = append(sample.Evidence, last)
			sample.identity(first, last)
		}

		valid := bound(sample, o) && sameAddr(sample.IP, task.IP)
		summary := maintenanceProbeSummary{}
		probeChecks := 0
		probeMatches := 0

		rows := make([]map[string]any, 0, len(sample.Evidence))
		counts := map[string]int{"activity": 0, "observation": 0}
		for i, e := range sample.Evidence {
			category := "observation"
			if i > 0 && i <= actionCount {
				category = "activity"
			}
			if e.Stages["request_write"] == "complete" {
				counts[category]++
			}
			if category == "observation" && valid {
				for _, p := range w.c.Probes {
					if p.Name != e.Name {
						continue
					}
					switch p.Kind {
					case "variations-country":
						if e.Country != "" {
							summary.VariationsCountry = e.Country
							probeChecks++
							if strings.EqualFold(e.Country, task.Target) {
								probeMatches++
							}
						}
					case "youtube-music":
						if e.Status != "" {
							summary.YouTubeMusicStatus = e.Status
							probeChecks++
							if e.Status == "AVAILABLE" {
								probeMatches++
							}
						}
					case "youtube-region":
						if e.Country != "" {
							summary.YouTubeRegionCountry = e.Country
							probeChecks++
							if strings.EqualFold(e.Country, task.Target) {
								probeMatches++
							}
						}
					}
				}
			}
			row := map[string]any{
				"name":             e.Name,
				"category":         category,
				"target":           e.Endpoint,
				"started":          e.Started,
				"local":            e.Local,
				"written":          e.Stages["request_write"] == "complete",
				"status":           e.Status,
				"code":             e.Code,
				"country":          e.Country,
				"detail":           e.Detail,
				"duration_ms":      e.DurationMS,
				"challenge_signal": hasChallengeSignal(e.Raw),
				"sample_bytes":     e.BodyRead,
				"redirect":         e.Location,
				"sha256":           e.SHA256,
				"truncated":        e.Truncated,
			}
			if hops, ok := hopCounts[i]; ok && hops > 0 {
				row["redirect_hops"] = hops
			}
			rows = append(rows, row)
		}
		summary.TargetMatched = valid && probeChecks > 0 && probeChecks == probeMatches

		result := map[string]any{
			"event":               "maintenance_round",
			"task":                task.ID,
			"node":                task.Node,
			"outlet":              task.Outlet,
			"ip":                  task.IP,
			"family":              task.Family,
			"target":              task.Target,
			"module":              module,
			"started":             started,
			"finished":            nowFn(),
			"verified":            valid,
			"observed":            sample.IP,
			"before":              reflected.String(),
			"state":               task.State,
			"actions_planned":     len(planned),
			"actions_sent":        actionCount,
			"actions_ok":          actionsOK,
			"rate_limited":        rateLimited,
			"challenge_detected":  challengeDetected,
			"probe_summary":       summary,
			"written_by_category": counts,
			"requests":            rows,
		}
		return json.NewEncoder(out).Encode(result)
	}
	return errors.New("task native address, interface or family is absent from this configuration")
}

func (w *recWorker) maintainSlot(ctx context.Context, taskID, module, lockPath string, out io.Writer) error {
	lock, err := acquireMaintainLock(lockPath)
	if err != nil {
		if errors.Is(err, errMaintainLockBusy) {
			return json.NewEncoder(out).Encode(map[string]any{
				"event":  "skipped",
				"reason": "lock_busy",
				"lock":   lockPath,
				"time":   time.Now().UTC(),
			})
		}
		return err
	}
	defer releaseMaintainLock(lock)

	list, err := w.tasks()
	if err != nil {
		return err
	}
	var targets []recoveryTask
	for _, t := range list {
		if taskID != "" && t.ID != taskID {
			continue
		}
		if t.Incidents == 0 || t.Node != w.p.Node || t.State == "PAUSED" || t.State == "RECOVERED" || t.PausedExperiments["B"] {
			continue
		}
		targets = append(targets, t)
	}
	if taskID != "" && len(targets) == 0 {
		return errors.New("task not found or not an active abnormal native task")
	}
	if len(targets) == 0 {
		return json.NewEncoder(out).Encode(map[string]any{
			"event":  "idle",
			"reason": "no_active_abnormal_tasks",
			"node":   w.p.Node,
			"time":   time.Now().UTC(),
		})
	}
	for _, t := range targets {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if err := w.maintainRound(ctx, t, maintenanceRoundOptions{Module: module}, out); err != nil {
			_ = json.NewEncoder(out).Encode(map[string]any{
				"event": "error",
				"task":  t.ID,
				"ip":    t.IP,
				"error": err.Error(),
				"time":  time.Now().UTC(),
			})
		}
	}
	return nil
}

func (w *recWorker) maintainLoop(ctx context.Context, taskID, module string, once bool, intervalOverride, jitterOverride int, noJitter bool, lockOverride string, out io.Writer) error {
	cfg := resolveMaintenancePolicy(w.p.Maintenance, w.p.Target, w.db)
	interval := cfg.IntervalSeconds
	if intervalOverride > 0 {
		interval = intervalOverride
	}
	jitter := cfg.JitterSeconds
	if jitterOverride >= 0 {
		jitter = jitterOverride
	}
	if noJitter {
		jitter = 0
	}
	lockPath := cfg.LockFile
	if lockOverride != "" {
		lockPath = lockOverride
	} else if taskID != "" {
		lockPath = w.db + ".maintain-" + taskID + ".lock"
	}

	rng := rand.New(rand.NewPCG(rand.Uint64(), rand.Uint64()))

	if once {
		if jitter > 0 && jitterOverride > 0 {
			delay := time.Duration(rng.IntN(jitter+1)) * time.Second
			if err := defaultSleep(ctx, delay); err != nil {
				return err
			}
		}
		return w.maintainSlot(ctx, taskID, module, lockPath, out)
	}

	for {
		slotStart := time.Now().UTC()
		if jitter > 0 {
			delay := time.Duration(rng.IntN(jitter+1)) * time.Second
			if err := defaultSleep(ctx, delay); err != nil {
				return err
			}
		}
		if err := w.maintainSlot(ctx, taskID, module, lockPath, out); err != nil {
			return err
		}
		nextSlot := slotStart.Add(time.Duration(interval) * time.Second)
		wait := time.Until(nextSlot)
		if wait < time.Second {
			wait = time.Duration(interval) * time.Second
		}
		if err := defaultSleep(ctx, wait); err != nil {
			return err
		}
	}
}
