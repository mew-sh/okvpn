package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

// regionInfo is one selectable exit region of a provider.
type regionInfo struct {
	ID      string // value passed to provider.Servers
	Name    string // display name
	Country string // 2-letter country code
}

// provider is one free VPN proxy backend.
type provider interface {
	Name() string
	Regions(ctx context.Context) ([]regionInfo, error)
	Servers(ctx context.Context, region string) ([]serverConfig, error)
	DefaultRegion(ctx context.Context) (regionInfo, error)
}

// apiHTTP is shared by provider API calls so connections to API hosts are reused
// instead of leaking an idle Transport per call.
var apiHTTP = &http.Client{
	Timeout:   30 * time.Second,
	Transport: apiTransport(),
}

func apiTransport() *http.Transport {
	return &http.Transport{
		DialContext:         dialWithDoH,
		DialTLSContext:      dialTLSWithDoH,
		MaxIdleConns:        16,
		MaxIdleConnsPerHost: 4,
		IdleConnTimeout:     60 * time.Second,
	}
}

// decoySNI is sent instead of the real hostname when the local network filters
// TLS by SNI (stats.urban-vpn.com is dropped that way). The server cert depends
// only on the target IP, so verification still runs against the real hostname.
const decoySNI = "example.com"

// dialTLSWithDoH completes the TLS handshake itself (rather than letting
// http.Transport do it) so a blocked SNI can be retried with a decoy.
func dialTLSWithDoH(ctx context.Context, network, addr string) (net.Conn, error) {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, err
	}
	raw, err := dialWithDoH(ctx, network, addr)
	if err != nil {
		return nil, err
	}
	conn := tls.Client(raw, &tls.Config{ServerName: host, NextProtos: []string{"http/1.1"}, MinVersion: tls.VersionTLS12})
	if herr := conn.HandshakeContext(ctx); herr == nil {
		return conn, nil
	} else {
		raw.Close()
		debugLog("tls %s failed (%v); retrying with decoy SNI", host, herr)
	}
	raw, err = dialWithDoH(ctx, network, addr)
	if err != nil {
		return nil, err
	}
	conn = tls.Client(raw, &tls.Config{
		ServerName:         decoySNI,
		InsecureSkipVerify: true, // verification is done in VerifyConnection against the real host
		NextProtos:         []string{"http/1.1"},
		MinVersion:         tls.VersionTLS12,
		VerifyConnection:   verifyConnectionFor(host),
	})
	if err := conn.HandshakeContext(ctx); err != nil {
		raw.Close()
		return nil, err
	}
	return conn, nil
}

// verifyConnectionFor verifies the peer chain and hostname like the default
// Go verifier, but against host instead of the (decoy) SNI that was sent.
func verifyConnectionFor(host string) func(tls.ConnectionState) error {
	return func(cs tls.ConnectionState) error {
		roots, err := x509.SystemCertPool()
		if err != nil {
			return err
		}
		return verifyPeerForHost(host, roots)(cs)
	}
}

// verifyPeerForHost checks the peer chain against roots and that the leaf is
// valid for host.
func verifyPeerForHost(host string, roots *x509.CertPool) func(tls.ConnectionState) error {
	return func(cs tls.ConnectionState) error {
		if len(cs.PeerCertificates) == 0 {
			return errors.New("tls: server sent no certificate")
		}
		inter := x509.NewCertPool()
		for _, c := range cs.PeerCertificates[1:] {
			inter.AddCert(c)
		}
		_, err := cs.PeerCertificates[0].Verify(x509.VerifyOptions{
			DNSName: host, Roots: roots, Intermediates: inter,
		})
		return err
	}
}

// ---- DoH fallback ----
// Some provider API hosts are DNS-poisoned (e.g. stats.urban-vpn.com resolves to
// 0.0.0.0 locally). When the system resolver fails, resolve over HTTPS instead.

const dohCacheTTL = 5 * time.Minute

var (
	dohHTTP = &http.Client{Timeout: 6 * time.Second}
	dohMu   sync.Mutex
	dohMap  = map[string]dohEntry{}
)

type dohEntry struct {
	ips   []string
	at    time.Time
	local bool // system dial already failed for this host: skip it until at expires
}

// dialWithDoH dials like net.Dialer, falling back to DoH-resolved IPs when the
// system resolver fails or returns a blackhole.
func dialWithDoH(ctx context.Context, network, addr string) (net.Conn, error) {
	var d net.Dialer
	host, port, err := net.SplitHostPort(addr)
	if err != nil || net.ParseIP(host) != nil {
		return d.DialContext(ctx, network, addr)
	}
	now := time.Now()
	dohMu.Lock()
	e, seen := dohMap[host]
	dohMu.Unlock()
	fresh := seen && now.Sub(e.at) < dohCacheTTL
	if !(fresh && e.local) {
		c, derr := d.DialContext(ctx, network, addr)
		if derr == nil {
			return c, nil
		}
		debugLog("direct dial %s failed (%v); trying DoH", addr, derr)
		if !fresh || len(e.ips) == 0 {
			ips, lerr := dohLookup(ctx, host)
			if lerr != nil {
				return nil, derr
			}
			e.ips = ips
		}
		e.at, e.local = now, true
		dohMu.Lock()
		dohMap[host] = e
		dohMu.Unlock()
	}
	var lastErr error
	for _, ip := range e.ips {
		c, derr := d.DialContext(ctx, network, net.JoinHostPort(ip, port))
		if derr == nil {
			return c, nil
		}
		lastErr = derr
	}
	if lastErr == nil {
		lastErr = fmt.Errorf("doh: no ips for %s", host)
	}
	return nil, lastErr
}

func dohLookup(ctx context.Context, host string) ([]string, error) {
	var lastErr error
	for _, base := range []string{"https://1.1.1.1/dns-query", "https://8.8.8.8/resolve"} {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, base+"?name="+url.QueryEscape(host)+"&type=A", nil)
		if err != nil {
			lastErr = err
			continue
		}
		req.Header.Set("Accept", "application/dns-json")
		resp, err := dohHTTP.Do(req)
		if err != nil {
			lastErr = err
			continue
		}
		data, rerr := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
		resp.Body.Close()
		if rerr != nil {
			lastErr = rerr
			continue
		}
		var out struct {
			Answer []struct {
				Type int    `json:"type"`
				Data string `json:"data"`
			} `json:"answer"`
		}
		if err := json.Unmarshal(data, &out); err != nil {
			lastErr = err
			continue
		}
		var ips []string
		for _, a := range out.Answer {
			if a.Type == 1 && net.ParseIP(a.Data) != nil {
				ips = append(ips, a.Data)
			}
		}
		if len(ips) > 0 {
			debugLog("doh %s -> %v", host, ips)
			return ips, nil
		}
		lastErr = fmt.Errorf("doh: no A record for %s", host)
	}
	return nil, lastErr
}

// fetchJSON performs an HTTP request and discards response headers.
func fetchJSON(ctx context.Context, via *upstream, method, rawURL string, hdr http.Header, body []byte) ([]byte, int, error) {
	data, code, _, err := fetchJSONResp(ctx, via, method, rawURL, hdr, body)
	return data, code, err
}

// fetchJSONResp is fetchJSON plus the response headers (needed for Retry-After).
// It tries direct first (DoH + decoy-SNI fallbacks cover DNS/SNI filtering);
// on a transport error it retries through the active upstream tunnel.
func fetchJSONResp(ctx context.Context, via *upstream, method, rawURL string, hdr http.Header, body []byte) ([]byte, int, http.Header, error) {
	do := func(c *http.Client) ([]byte, int, http.Header, error) {
		var rdr io.Reader
		if body != nil {
			rdr = bytes.NewReader(body)
		}
		req, err := http.NewRequestWithContext(ctx, method, rawURL, rdr)
		if err != nil {
			return nil, 0, nil, err
		}
		for k, vals := range hdr {
			for _, v := range vals {
				req.Header.Add(k, v)
			}
		}
		resp, err := c.Do(req)
		if err != nil {
			return nil, 0, nil, err
		}
		defer resp.Body.Close()
		data, err := io.ReadAll(io.LimitReader(resp.Body, 8<<20))
		return data, resp.StatusCode, resp.Header, err
	}
	direct := apiHTTP
	var data []byte
	var code int
	var respHdr http.Header
	var err error
	for attempt := range 3 { // some provider APIs drop connections intermittently
		data, code, respHdr, err = do(direct)
		if err == nil {
			return data, code, respHdr, nil
		}
		if attempt < 2 {
			select {
			case <-ctx.Done():
				return nil, 0, nil, err
			case <-time.After(700 * time.Millisecond):
			}
		}
	}
	host := rawURL
	if u, perr := url.Parse(rawURL); perr == nil {
		host = u.Host
	}
	debugLog("direct %s %s failed (%v); retrying via upstream tunnel", method, host, err)
	lastErr := err
	for _, tunnel := range tunnelCandidates(via) {
		viaClient := &http.Client{
			Timeout: 30 * time.Second,
			Transport: &http.Transport{
				DisableKeepAlives: true,
				DialContext: func(_ context.Context, _, addr string) (net.Conn, error) {
					return tunnel.dialOnce(addr)
				},
			},
		}
		data, code, respHdr, cerr := do(viaClient)
		if cerr == nil {
			debugLog("%s %s ok via tunnel", method, host)
			return data, code, respHdr, nil
		}
		lastErr = cerr
		debugLog("tunnel %s %s failed: %v", method, host, cerr)
	}
	return nil, 0, nil, lastErr
}

// tunnelCandidates returns the upstream to try when a provider API is
// unreachable directly: only the active upstream, if it has servers.
func tunnelCandidates(via *upstream) []*upstream {
	if via != nil && via.count() > 0 {
		return []*upstream{via}
	}
	return nil
}

// ---- VeePN (free anonymous session or premium magictoken; HTTPS proxy + basic auth) ----

type veepnProvider struct {
	api *apiClient
}

func (p *veepnProvider) Name() string { return "veepn" }

// tierFilter returns the location proxyType: 1 for premium, 0 for free.
func (p *veepnProvider) tierFilter() int {
	if p.api.premium {
		return 1
	}
	return 0
}

func (p *veepnProvider) locations(ctx context.Context) ([]location, error) {
	locs, err := p.api.listLocations(ctx) // callAuthed launches free session on demand
	if err != nil {
		return nil, err
	}
	want := p.tierFilter()
	out := make([]location, 0, len(locs))
	for _, l := range locs {
		if l.ProxyType == want {
			out = append(out, l)
		}
	}
	return out, nil
}

func (p *veepnProvider) Regions(ctx context.Context) ([]regionInfo, error) {
	locs, err := p.locations(ctx)
	if err != nil {
		return nil, err
	}
	out := make([]regionInfo, 0, len(locs))
	for _, l := range locs {
		out = append(out, regionInfo{ID: l.Region, Name: l.Name, Country: l.CountryCode})
	}
	return out, nil
}

func (p *veepnProvider) Servers(ctx context.Context, region string) ([]serverConfig, error) {
	locs, err := p.locations(ctx)
	if err != nil {
		return nil, err
	}
	var locType int
	var name string
	for _, l := range locs {
		if l.Region == region {
			locType = l.Type
			name = l.Name
			break
		}
	}
	servers, err := p.api.serverList(ctx, region, locType)
	if err != nil {
		return nil, err
	}
	for i := range servers {
		if servers[i].Name == "" {
			servers[i].Name = name
		}
	}
	return servers, nil
}

func (p *veepnProvider) DefaultRegion(ctx context.Context) (regionInfo, error) {
	if opt, err := p.api.optimalLocation(ctx); err == nil && opt.Region != "" {
		return regionInfo{ID: opt.Region, Name: opt.Name, Country: opt.CountryCode}, nil
	}
	regs, err := p.Regions(ctx)
	if err != nil {
		return regionInfo{}, err
	}
	if len(regs) == 0 {
		return regionInfo{}, errors.New("veepn: no locations")
	}
	return regs[0], nil
}

// ---- Browsec (live list from bmtr/cloudfront API, config fallback; HTTPS proxy, no auth) ----

type browsecProvider struct {
	mu       sync.Mutex
	via      *upstream
	fallback *browsecList // config "browsec" section, used when the live API fails
	cache    *browsecList
	cacheAt  time.Time
}

type browsecServer struct {
	Host string `json:"host"`
	Port int    `json:"port"`
}

type browsecCountry struct {
	TimezoneOffset int             `json:"timezoneOffset"`
	Servers        []browsecServer `json:"servers"`
	PremiumServers []browsecServer `json:"premium_servers"`
}

type browsecList struct {
	Version              int64                     `json:"version"`
	Countries            map[string]browsecCountry `json:"countries"`
	RecommendedCountries struct {
		Free    []string `json:"free"`
		Premium []string `json:"premium"`
	} `json:"recommended_countries"`
}

var browsecAPIURLs = []string{
	"https://e4.bmtr.org/api/v1/servers?stdomains=1&cid=",
	"https://e5.bmtr.org/api/v1/servers?stdomains=1&cid=",
	"https://dikpnngjfcoep.cloudfront.net/v1/servers?stdomains=1&cid=",
}

func (p *browsecProvider) Name() string { return "browsec" }

func (p *browsecProvider) list(ctx context.Context) (*browsecList, error) {
	p.mu.Lock()
	if p.cache != nil && time.Since(p.cacheAt) < 30*time.Minute {
		l := p.cache
		p.mu.Unlock()
		return l, nil
	}
	p.mu.Unlock()
	hdr := http.Header{"X-Browsec-Version": []string{"4.2.0"}, "Accept": []string{"application/json"}}
	cid, _ := randomUDID()
	var lastErr error
	for _, base := range browsecAPIURLs {
		data, code, err := fetchJSON(ctx, p.via, http.MethodGet, base+cid, hdr, nil)
		if err != nil {
			lastErr = err
			continue
		}
		if code != http.StatusOK {
			lastErr = fmt.Errorf("%s: status %d", base, code)
			continue
		}
		var l browsecList
		if err := json.Unmarshal(data, &l); err != nil || len(l.Countries) == 0 {
			lastErr = fmt.Errorf("%s: bad list", base)
			continue
		}
		p.mu.Lock()
		p.cache = &l
		p.cacheAt = time.Now()
		p.mu.Unlock()
		debugLog("browsec: live list version %d, %d countries", l.Version, len(l.Countries))
		return &l, nil
	}
	if p.fallback != nil && len(p.fallback.Countries) > 0 {
		debugLog("browsec: live API failed (%v); using config snapshot", lastErr)
		return p.fallback, nil
	}
	return nil, fmt.Errorf("browsec server list: %v", lastErr)
}

func (p *browsecProvider) countryIDs(l *browsecList) []string {
	ids := make([]string, 0, len(l.Countries))
	for k, v := range l.Countries {
		if len(v.Servers) > 0 {
			ids = append(ids, k)
		}
	}
	sort.Strings(ids)
	return ids
}

func (p *browsecProvider) Regions(ctx context.Context) ([]regionInfo, error) {
	l, err := p.list(ctx)
	if err != nil {
		return nil, err
	}
	ids := p.countryIDs(l)
	out := make([]regionInfo, 0, len(ids))
	for _, id := range ids {
		cc := strings.ToUpper(id)
		out = append(out, regionInfo{ID: id, Name: cc, Country: cc})
	}
	return out, nil
}

func (p *browsecProvider) Servers(ctx context.Context, region string) ([]serverConfig, error) {
	l, err := p.list(ctx)
	if err != nil {
		return nil, err
	}
	c, ok := l.Countries[region]
	if !ok || len(c.Servers) == 0 {
		return nil, fmt.Errorf("browsec: region %q not found", region)
	}
	cc := strings.ToUpper(region)
	out := make([]serverConfig, 0, len(c.Servers))
	for _, s := range c.Servers {
		out = append(out, serverConfig{Protocol: "https", Port: s.Port, Addr: []string{s.Host}, Region: region, Name: cc})
	}
	return out, nil
}

func (p *browsecProvider) DefaultRegion(ctx context.Context) (regionInfo, error) {
	l, err := p.list(ctx)
	if err != nil {
		return regionInfo{}, err
	}
	ids := p.countryIDs(l)
	if len(ids) == 0 {
		return regionInfo{}, errors.New("browsec: no regions")
	}
	pick := ids[0]
	for _, rec := range l.RecommendedCountries.Free {
		if _, ok := l.Countries[rec]; ok && len(l.Countries[rec].Servers) > 0 {
			pick = rec
			break
		}
	}
	cc := strings.ToUpper(pick)
	return regionInfo{ID: pick, Name: cc, Country: cc}, nil
}

// ---- Urban VPN (anonymous register -> security token -> per-server accs-proxy token; HTTP proxy, user:token pass:1) ----

const (
	urbanBackoffBase       = time.Second
	urbanBackoffMax        = 8 * time.Second
	urbanMaxAttempts       = 3
	urbanRateLimitCooldown = 60 * time.Second
	urbanMaxRetryWait      = 5 * time.Second
)

// urbanState is the persistent auth/cooldown state for Urban VPN and 1ClickVPN.
// It is saved in the config file so a restart does not trigger a new anonymous
// registration (which quickly hits the API rate limit).
type urbanState struct {
	Anon         string `json:"anon,omitempty"`
	Sec          string `json:"sec,omitempty"`
	BlockedUntil int64  `json:"blocked_until,omitempty"` // unix ms; rate-limit cooldown
}

// urbanProvider is shared by the Urban VPN and 1ClickVPN backends (identical API shape).
type urbanProvider struct {
	name         string
	clientApp    string
	proURL       string
	statsURL     string
	mu           sync.Mutex
	authMu       sync.Mutex // serializes ensureSec (one registration at a time)
	persistMu    sync.Mutex // serializes config writes of state
	via          *upstream
	anon         string
	sec          string
	blockedUntil time.Time
	onState      func(urbanState)
	countries    []urbanCountry
	countriesAt  time.Time

	backoffBase  time.Duration
	backoffMax   time.Duration
	maxAttempts  int
	cooldownWait time.Duration
}

func newUrbanProvider(via *upstream) *urbanProvider {
	return &urbanProvider{
		name: "urban", clientApp: "URBAN_VPN_BROWSER_EXTENSION",
		proURL: "https://api-pro.urban-vpn.com/rest/v1", statsURL: "https://stats.urban-vpn.com/api/rest/v2", via: via,
		backoffBase: urbanBackoffBase, backoffMax: urbanBackoffMax,
		maxAttempts: urbanMaxAttempts, cooldownWait: urbanRateLimitCooldown,
	}
}

func new1ClickProvider(via *upstream) *urbanProvider {
	return &urbanProvider{
		name: "1click", clientApp: "ONECLICK_VPN_BROWSER_EXTENSION",
		proURL: "https://api.1clickvpn.com/rest/v1", statsURL: "https://stats.1clickvpn.com/api/rest/v2", via: via,
		backoffBase: urbanBackoffBase, backoffMax: urbanBackoffMax,
		maxAttempts: urbanMaxAttempts, cooldownWait: urbanRateLimitCooldown,
	}
}

func (p *urbanProvider) loadState(st *urbanState) {
	if st == nil {
		return
	}
	p.mu.Lock()
	p.anon, p.sec = st.Anon, st.Sec
	if st.BlockedUntil > 0 {
		if until := time.UnixMilli(st.BlockedUntil); until.After(time.Now()) {
			p.blockedUntil = until
		}
	}
	p.mu.Unlock()
}

func (p *urbanProvider) setStateSaver(fn func(urbanState)) {
	p.mu.Lock()
	p.onState = fn
	p.mu.Unlock()
}

func (p *urbanProvider) persistState() {
	p.persistMu.Lock()
	defer p.persistMu.Unlock()
	p.mu.Lock()
	st := urbanState{Anon: p.anon, Sec: p.sec}
	if !p.blockedUntil.IsZero() {
		st.BlockedUntil = p.blockedUntil.UnixMilli()
	}
	saver := p.onState
	p.mu.Unlock()
	if saver != nil {
		saver(st)
	}
}

func (p *urbanProvider) cooldownError() error {
	p.mu.Lock()
	until := p.blockedUntil
	p.mu.Unlock()
	if until.IsZero() || !time.Now().Before(until) {
		return nil
	}
	return fmt.Errorf("%s: rate limited; retry after %s", p.name, time.Until(until).Round(time.Second))
}

func (p *urbanProvider) setCooldown(d time.Duration) {
	if d <= 0 {
		return
	}
	p.mu.Lock()
	p.blockedUntil = time.Now().Add(d)
	p.mu.Unlock()
	p.persistState()
}

func (p *urbanProvider) clearCooldown() {
	p.mu.Lock()
	had := !p.blockedUntil.IsZero()
	if had {
		p.blockedUntil = time.Time{}
	}
	p.mu.Unlock()
	if had {
		p.persistState()
	}
}

func (p *urbanProvider) retryBase() time.Duration {
	if p.backoffBase > 0 {
		return p.backoffBase
	}
	return urbanBackoffBase
}

func (p *urbanProvider) retryMax() time.Duration {
	if p.backoffMax > 0 {
		return p.backoffMax
	}
	return urbanBackoffMax
}

func (p *urbanProvider) retryAttempts() int {
	if p.maxAttempts > 0 {
		return p.maxAttempts
	}
	return urbanMaxAttempts
}

func (p *urbanProvider) defaultCooldown() time.Duration {
	if p.cooldownWait > 0 {
		return p.cooldownWait
	}
	return urbanRateLimitCooldown
}

// retryAfterDelay parses a Retry-After header (seconds or HTTP date).
func retryAfterDelay(h http.Header) time.Duration {
	if h == nil {
		return 0
	}
	s := strings.TrimSpace(h.Get("Retry-After"))
	if s == "" {
		return 0
	}
	if secs, err := strconv.Atoi(s); err == nil && secs > 0 {
		return time.Duration(secs) * time.Second
	}
	if t, err := http.ParseTime(s); err == nil {
		if d := time.Until(t); d > 0 {
			return d
		}
	}
	return 0
}

type urbanAddr struct {
	Host string `json:"host"`
	Port int    `json:"port"`
}

type urbanServer struct {
	Name    string `json:"name"`
	City    string `json:"city"`
	Address struct {
		Primary *urbanAddr `json:"primary"`
		SSL     *urbanAddr `json:"ssl"`
	} `json:"address"`
	Weight                  int    `json:"weight"`
	Signature               string `json:"signature"`
	SignatureExpirationTime int64  `json:"signatureExpirationTime"`
}

type urbanCountry struct {
	Code struct {
		ISO2 string `json:"iso2"`
	} `json:"code"`
	Title   string `json:"title"`
	Servers struct {
		Elements []urbanServer `json:"elements"`
	} `json:"servers"`
}

func (p *urbanProvider) Name() string { return p.name }

func (p *urbanProvider) do(ctx context.Context, method, fullURL string, body any, token string) ([]byte, int, error) {
	hdr := http.Header{
		"Accept":        []string{"application/json"},
		"Content-Type":  []string{"application/json"},
		"X-Client-App":  []string{p.clientApp},
		"Pragma":        []string{"no-cache"},
		"Cache-Control": []string{"no-cache"},
	}
	if token != "" {
		hdr.Set("Authorization", "Bearer "+token)
	}
	var raw []byte
	if body != nil {
		var err error
		raw, err = json.Marshal(body)
		if err != nil {
			return nil, 0, err
		}
	}
	attempts := p.retryAttempts()
	base := p.retryBase()
	maxBackoff := p.retryMax()
	for attempt := range attempts {
		if err := p.cooldownError(); err != nil {
			return nil, 0, err
		}
		data, code, respHdr, err := fetchJSONResp(ctx, p.via, method, fullURL, hdr, raw)
		if err != nil {
			return nil, 0, err
		}
		if code != http.StatusTooManyRequests {
			p.clearCooldown()
			return data, code, nil
		}
		retryAfter := retryAfterDelay(respHdr)
		delay := retryAfter
		if delay <= 0 {
			delay = base << attempt
			if delay > maxBackoff {
				delay = maxBackoff
			}
		}
		last := attempt == attempts-1
		if last || delay > urbanMaxRetryWait {
			cooldown := delay
			if retryAfter <= 0 && cooldown < p.defaultCooldown() {
				cooldown = p.defaultCooldown()
			}
			p.setCooldown(cooldown)
			return nil, code, fmt.Errorf("%s: rate limited (429); retry after %s", p.name, cooldown.Round(time.Second))
		}
		if deadline, ok := ctx.Deadline(); ok && time.Until(deadline) <= delay {
			p.setCooldown(delay)
			return nil, code, fmt.Errorf("%s: rate limited (429); retry after %s", p.name, delay.Round(time.Second))
		}
		debugLog("%s: 429, backing off %s (attempt %d/%d)", p.name, delay, attempt+1, attempts)
		timer := time.NewTimer(delay)
		select {
		case <-ctx.Done():
			timer.Stop()
			return nil, 0, ctx.Err()
		case <-timer.C:
		}
	}
	return nil, 0, fmt.Errorf("%s: rate limited (429)", p.name)
}

func (p *urbanProvider) ensureSec(ctx context.Context) (string, error) {
	p.authMu.Lock()
	defer p.authMu.Unlock()
	p.mu.Lock()
	sec, anon := p.sec, p.anon
	p.mu.Unlock()
	if sec != "" {
		return sec, nil
	}
	var lastErr error
	for range 2 { // extension reregisters on 400/401 from the auth endpoints
		if anon == "" {
			data, code, err := p.do(ctx, http.MethodPost,
				p.proURL+"/registrations/clientApps/"+p.clientApp+"/users/anonymous",
				map[string]any{"clientApp": map[string]any{"name": p.clientApp, "browser": "CHROME"}}, "")
			if err != nil {
				return "", err
			}
			if code != http.StatusOK {
				return "", fmt.Errorf("%s register: status %d: %s", p.name, code, truncate(data, 150))
			}
			var res struct {
				Value string `json:"value"`
			}
			if err := json.Unmarshal(data, &res); err != nil || res.Value == "" {
				return "", fmt.Errorf("%s register: bad response %s", p.name, truncate(data, 150))
			}
			anon = res.Value
			p.mu.Lock()
			p.anon = anon
			p.mu.Unlock()
			p.persistState()
			debugLog("%s: anonymous user registered", p.name)
		}
		data, code, err := p.do(ctx, http.MethodPost, p.proURL+"/security/tokens/accs",
			map[string]any{"type": "accs", "clientApp": map[string]any{"name": p.clientApp}}, anon)
		if err != nil {
			return "", err
		}
		if code == http.StatusBadRequest || code == http.StatusUnauthorized {
			p.mu.Lock()
			p.anon, p.sec = "", ""
			p.mu.Unlock()
			p.persistState()
			anon = ""
			lastErr = fmt.Errorf("%s security token: status %d: %s", p.name, code, truncate(data, 150))
			continue
		}
		if code != http.StatusOK {
			return "", fmt.Errorf("%s security token: status %d: %s", p.name, code, truncate(data, 150))
		}
		var res struct {
			Value string `json:"value"`
		}
		if err := json.Unmarshal(data, &res); err != nil || res.Value == "" {
			return "", fmt.Errorf("%s security token: bad response %s", p.name, truncate(data, 150))
		}
		p.mu.Lock()
		p.sec = res.Value
		p.mu.Unlock()
		p.persistState()
		debugLog("%s: security token acquired", p.name)
		return res.Value, nil
	}
	return "", lastErr
}

func (p *urbanProvider) countriesList(ctx context.Context) ([]urbanCountry, error) {
	p.mu.Lock()
	if p.countries != nil && time.Since(p.countriesAt) < 20*time.Minute {
		c := p.countries
		p.mu.Unlock()
		return c, nil
	}
	p.mu.Unlock()
	var lastErr error
	for range 2 {
		sec, err := p.ensureSec(ctx)
		if err != nil {
			return nil, err
		}
		data, code, err := p.do(ctx, http.MethodGet, p.statsURL+"/entrypoints/countries", nil, sec)
		if err != nil {
			return nil, err
		}
		if code == http.StatusUnauthorized {
			p.mu.Lock()
			p.sec = ""
			p.mu.Unlock()
			p.persistState()
			lastErr = fmt.Errorf("%s countries: 401 token expired", p.name)
			continue
		}
		if code != http.StatusOK {
			return nil, fmt.Errorf("urban countries: status %d: %s", code, truncate(data, 150))
		}
		var res struct {
			Countries struct {
				Elements []urbanCountry `json:"elements"`
			} `json:"countries"`
		}
		if err := json.Unmarshal(data, &res); err != nil {
			return nil, fmt.Errorf("urban countries: %w", err)
		}
		if len(res.Countries.Elements) == 0 {
			return nil, errors.New("urban countries: empty list")
		}
		p.mu.Lock()
		p.countries = res.Countries.Elements
		p.countriesAt = time.Now()
		p.mu.Unlock()
		debugLog("urban: %d countries", len(res.Countries.Elements))
		return res.Countries.Elements, nil
	}
	return nil, lastErr
}

func (p *urbanProvider) Regions(ctx context.Context) ([]regionInfo, error) {
	cs, err := p.countriesList(ctx)
	if err != nil {
		return nil, err
	}
	out := make([]regionInfo, 0, len(cs))
	for _, c := range cs {
		if len(c.Servers.Elements) == 0 {
			continue
		}
		out = append(out, regionInfo{ID: strings.ToLower(c.Code.ISO2), Name: c.Title, Country: strings.ToUpper(c.Code.ISO2)})
	}
	return out, nil
}

func (p *urbanProvider) DefaultRegion(ctx context.Context) (regionInfo, error) {
	if sec, err := p.ensureSec(ctx); err == nil {
		data, code, err := p.do(ctx, http.MethodGet, p.statsURL+"/entrypoints/autoserver", nil, sec)
		if err == nil && code == http.StatusOK {
			var res struct {
				Server struct {
					Country struct {
						Code struct {
							ISO2 string `json:"iso2"`
						} `json:"code"`
						Title string `json:"title"`
					} `json:"country"`
				} `json:"server"`
			}
			if json.Unmarshal(data, &res) == nil && res.Server.Country.Code.ISO2 != "" {
				return regionInfo{ID: strings.ToLower(res.Server.Country.Code.ISO2), Name: res.Server.Country.Title, Country: strings.ToUpper(res.Server.Country.Code.ISO2)}, nil
			}
		}
	}
	regs, err := p.Regions(ctx)
	if err != nil {
		return regionInfo{}, err
	}
	if len(regs) == 0 {
		return regionInfo{}, errors.New("urban: no regions")
	}
	return regs[0], nil
}

func (p *urbanProvider) Servers(ctx context.Context, region string) ([]serverConfig, error) {
	var lastErr error
	for range 2 {
		cs, err := p.countriesList(ctx)
		if err != nil {
			return nil, err
		}
		var found *urbanCountry
		for i := range cs {
			if strings.EqualFold(cs[i].Code.ISO2, region) {
				found = &cs[i]
				break
			}
		}
		if found == nil || len(found.Servers.Elements) == 0 {
			return nil, fmt.Errorf("urban: region %q not found", region)
		}
		now := time.Now().UnixMilli()
		var picked []urbanServer
		for _, s := range found.Servers.Elements {
			if s.Address.Primary == nil || s.Address.Primary.Host == "" || s.Address.Primary.Port <= 0 {
				continue
			}
			if s.SignatureExpirationTime > 0 && s.SignatureExpirationTime < now {
				continue
			}
			picked = append(picked, s)
			if len(picked) == 3 {
				break
			}
		}
		if len(picked) == 0 {
			p.mu.Lock()
			p.countries = nil
			p.mu.Unlock()
			lastErr = fmt.Errorf("urban: no unexpired servers for %q", region)
			continue
		}
		sec, err := p.ensureSec(ctx)
		if err != nil {
			return nil, err
		}
		var out []serverConfig
		for _, s := range picked {
			data, code, err := p.do(ctx, http.MethodPost, p.proURL+"/security/tokens/accs-proxy",
				map[string]any{"type": "accs-proxy", "clientApp": map[string]any{"name": p.clientApp}, "signature": s.Signature}, sec)
			if err != nil {
				lastErr = err
				continue
			}
			if code == http.StatusUnauthorized {
				p.mu.Lock()
				p.sec = ""
				p.mu.Unlock()
				p.persistState()
				lastErr = fmt.Errorf("%s proxy token: 401 token expired", p.name)
				break
			}
			if code != http.StatusOK {
				lastErr = fmt.Errorf("urban proxy token: status %d: %s", code, truncate(data, 120))
				continue
			}
			var tok struct {
				Value          string `json:"value"`
				ExpirationTime int64  `json:"expirationTime"`
			}
			if json.Unmarshal(data, &tok) != nil || tok.Value == "" {
				continue
			}
			sc := serverConfig{
				Username: tok.Value, Password: "1", Region: region, Name: found.Title,
				Protocol: "http", Port: s.Address.Primary.Port, Addr: []string{s.Address.Primary.Host},
			}
			if tok.ExpirationTime > 0 {
				sc.Expires = time.UnixMilli(tok.ExpirationTime)
			}
			out = append(out, sc)
		}
		if len(out) > 0 {
			return out, nil
		}
	}
	if lastErr == nil {
		lastErr = fmt.Errorf("urban: no servers for %q", region)
	}
	return nil, lastErr
}
