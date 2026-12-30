package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
)

// ---- VeePN free API client (mirrors the extension's flow) ----

const (
	apiBase        = "https://antpeak.com" // free tier
	apiBasePremium = "https://zorvian.com" // premium tier (extension: xa class)
	uaString       = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"
	appVersion     = "6.0.1"
	deviceName     = "Chrome 131"
	timeZone       = "UTC"
	maxUpstream    = 3 // addresses to try per connection
	dialTimeout    = 5 * time.Second
	connectTimeout = 8 * time.Second
	warmMax        = 64 // prefetched TLS conns kept ready to cut RTTs
	warmTTL        = 6 * time.Second
	badServerTTL   = 30 * time.Second
)

// version is overridden at release build time via -ldflags "-X main.version=...".
var version = "dev"

// Tunnel state values persisted in config.json as "state".
const (
	stateRunning = "running"
	stateStopped = "stopped"
)

// clientTimeout bounds how long a local client may take to send its handshake;
// a var so tests can shrink it.
var clientTimeout = 30 * time.Second

// tlsCache enables session resumption for repeated dials to the same upstream host.
var tlsCache = tls.NewLRUClientSessionCache(64)

type apiClient struct {
	http    *http.Client
	udid    string
	premium bool   // false = antpeak free, true = zorvian premium
	baseURL string // test override; "" = tier domain
	mu      sync.Mutex
	token   string
	refresh string // premium only
	expiry  time.Time
}

func (c *apiClient) base() string {
	if c.baseURL != "" {
		return c.baseURL
	}
	if c.premium {
		return apiBasePremium
	}
	return apiBase
}

type deviceInfo struct {
	UDID            string `json:"udid"`
	AppVersion      string `json:"appVersion"`
	Platform        string `json:"platform"`
	PlatformVersion string `json:"platformVersion"`
	TimeZone        string `json:"timeZone"`
	DeviceName      string `json:"deviceName"`
}

type serverConfig struct {
	Username string    `json:"username"`
	Password string    `json:"password"`
	Region   string    `json:"region"`
	Name     string    `json:"regionName"`
	Protocol string    `json:"protocol"`
	Port     int       `json:"port"`
	RpzPort  int       `json:"rpz_port"`
	Addr     []string  `json:"addresses"`
	Expires  time.Time `json:"-"` // zero = never; urban proxy tokens expire ~30 min
	Insecure bool      `json:"-"` // skip upstream proxy cert verify (Turbo's rotated certs)
}

type location struct {
	ID          string `json:"id"`
	Name        string `json:"name"`
	Region      string `json:"region"`
	CountryCode string `json:"countryCode"`
	Type        int    `json:"type"`
	ProxyType   int    `json:"proxyType"` // 0 = free
}

type locationsResp struct {
	Locations []location `json:"locations"`
}

func newAPIClient() *apiClient {
	// apiTransport adds a DoH fallback when local DNS fails or is poisoned
	return &apiClient{http: &http.Client{Timeout: 30 * time.Second, Transport: apiTransport()}}
}

func (c *apiClient) device() deviceInfo {
	return deviceInfo{
		UDID: c.udid, AppVersion: appVersion, Platform: "chrome",
		PlatformVersion: uaString, TimeZone: timeZone, DeviceName: deviceName,
	}
}

func (c *apiClient) call(ctx context.Context, method, path string, body any, authed bool) ([]byte, int, error) {
	var rdr io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			return nil, 0, err
		}
		rdr = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, c.base()+path, rdr)
	if err != nil {
		return nil, 0, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	if authed {
		c.mu.Lock()
		req.Header.Set("Authorization", "Bearer "+c.token)
		c.mu.Unlock()
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return nil, 0, err
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(resp.Body)
	return data, resp.StatusCode, err
}

// launch gets/refreshes the anonymous session token (extension: POST /v3/launch/).
func (c *apiClient) launch(ctx context.Context) error {
	debugLog("POST /v3/launch/")
	data, code, err := c.call(ctx, http.MethodPost, "/v3/launch/", c.device(), false)
	if err != nil {
		debugLog("launch network error: %v", err)
		return err
	}
	if code != http.StatusOK {
		debugLog("launch status %d", code)
		return fmt.Errorf("launch: status %d: %s", code, truncate(data, 200))
	}
	debugLog("launch ok")
	var out struct {
		Access string `json:"access"`
	}
	if err := json.Unmarshal(data, &out); err != nil || out.Access == "" {
		return fmt.Errorf("launch: bad response: %s", truncate(data, 200))
	}
	c.mu.Lock()
	c.token = out.Access
	// shortcut: extension refreshes on 70h/30min windows; renew daily is plenty for a CLI.
	c.expiry = time.Now().Add(12 * time.Hour)
	c.mu.Unlock()
	return nil
}

func (c *apiClient) callAuthed(ctx context.Context, method, path string, body any) ([]byte, error) {
	c.mu.Lock()
	expired := time.Now().After(c.expiry) || c.token == ""
	premium := c.premium
	c.mu.Unlock()
	if expired {
		if premium {
			if err := c.renewSession(ctx); err != nil {
				return nil, err
			}
		} else if err := c.launch(ctx); err != nil {
			return nil, err
		}
	}
	for range 2 {
		debugLog("%s %s (premium=%v)", method, path, premium)
		data, code, err := c.call(ctx, method, path, body, true)
		if err != nil {
			debugLog("%s network error: %v", path, err)
			return nil, err
		}
		debugLog("%s -> %d", path, code)
		if code == http.StatusUnauthorized { // token rejected -> refresh once
			if premium {
				if err := c.renewSession(ctx); err != nil {
					return nil, err
				}
			} else if err := c.launch(ctx); err != nil {
				return nil, err
			}
			continue
		}
		if code != http.StatusOK {
			return nil, fmt.Errorf("%s: status %d: %s", path, code, truncate(data, 200))
		}
		return data, nil
	}
	return nil, errors.New("auth loop")
}

// renewSession is the premium refresh: POST /v3/token/ with Bearer <refreshToken> + deviceInfo
// (extension xa.renewSession).
func (c *apiClient) renewSession(ctx context.Context) error {
	c.mu.Lock()
	refresh := c.refresh
	c.mu.Unlock()
	if refresh == "" {
		return errors.New("no refresh token (premium session dead, need new magic token)")
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.base()+"/v3/token/", nil)
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	req.Header.Set("Authorization", "Bearer "+refresh)
	// extension sends deviceInfo as body
	body, _ := json.Marshal(c.device())
	req.Body = io.NopCloser(bytes.NewReader(body))
	resp, err := c.http.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	data, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("token refresh: status %d: %s", resp.StatusCode, truncate(data, 200))
	}
	var out struct {
		Access  string `json:"access"`
		Refresh string `json:"refresh"`
	}
	if err := json.Unmarshal(data, &out); err != nil || out.Access == "" {
		return fmt.Errorf("token refresh: bad response: %s", truncate(data, 200))
	}
	c.mu.Lock()
	c.token = out.Access
	if out.Refresh != "" {
		c.refresh = out.Refresh
	}
	c.expiry = time.Now().Add(12 * time.Hour)
	c.mu.Unlock()
	return nil
}

func (c *apiClient) listLocations(ctx context.Context) ([]location, error) {
	data, err := c.callAuthed(ctx, http.MethodGet, "/v3/location/extension/", nil)
	if err != nil {
		return nil, err
	}
	var out locationsResp
	if err := json.Unmarshal(data, &out); err != nil {
		return nil, err
	}
	return out.Locations, nil
}

func (c *apiClient) optimalLocation(ctx context.Context) (*location, error) {
	data, err := c.callAuthed(ctx, http.MethodGet, "/v3/location/optimal/", nil)
	if err != nil {
		return nil, err
	}
	var opt location
	if err := json.Unmarshal(data, &opt); err != nil || opt.Region == "" {
		return nil, fmt.Errorf("optimal: bad response: %s", truncate(data, 200))
	}
	return &opt, nil
}

func (c *apiClient) serverList(ctx context.Context, region string, locType int) ([]serverConfig, error) {
	data, err := c.callAuthed(ctx, http.MethodPost, "/v3/server/list/",
		map[string]any{"protocol": "https", "region": region, "type": locType})
	if err != nil {
		return nil, err
	}
	var out []serverConfig
	if err := json.Unmarshal(data, &out); err != nil {
		return nil, err
	}
	if len(out) == 0 {
		return nil, errors.New("empty server list")
	}
	return out, nil
}

func truncate(b []byte, n int) string {
	if len(b) > n {
		return string(b[:n]) + "..."
	}
	return string(b)
}

// randomUDID generates a fresh UUID v4 each run; the API accepts any >=16 chars.
func randomUDID() (string, error) {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	b[6] = (b[6] & 0x0f) | 0x40 // UUID v4
	b[8] = (b[8] & 0x3f) | 0x80
	return fmt.Sprintf("%x-%x-%x-%x-%x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:16]), nil
}

// ---- Upstream: TLS-wrapped HTTP CONNECT to VeePN servers (protocol "https") ----

type upstream struct {
	mu        sync.Mutex
	servers   []serverConfig
	idx       int
	bad       map[string]time.Time // host:port -> skip until
	onSwap    func(n int)          // set by TUI; called after hot-swap
	dialerMu  sync.Mutex
	dialer    func(host, port string) (net.Conn, error) // set by proxyServer for custom DNS
	refreshMu sync.Mutex
	refresher func(context.Context) ([]serverConfig, error) // re-fetch creds when expired/rejected
	refreshAt time.Time
	refreshOK bool
	warmMu    sync.Mutex
	warm      []warmConn
	warmGen   uint64
	warmFill  int
}

// warmConn is a TCP (+TLS) connection to an upstream server that has not sent
// any request yet; taking it skips the slow dial+handshake on the request path.
type warmConn struct {
	conn net.Conn
	sc   serverConfig
	host string
	at   time.Time
}

// connectStatusError is a non-200 CONNECT reply from the upstream proxy.
type connectStatusError struct{ code int }

func (e *connectStatusError) Error() string {
	return fmt.Sprintf("upstream CONNECT status %d", e.code)
}

// setRefresher installs the provider callback used to refetch server credentials.
func (u *upstream) setRefresher(f func(context.Context) ([]serverConfig, error)) {
	u.mu.Lock()
	u.refresher = f
	u.mu.Unlock()
}

// swap atomically replaces the server list; in-flight conns stay on old dials.
func (u *upstream) swap(servers []serverConfig) {
	u.mu.Lock()
	u.servers = servers
	u.idx = 0
	u.bad = nil
	u.refreshAt = time.Time{}
	u.refreshOK = false
	n := len(servers)
	cb := u.onSwap
	u.mu.Unlock()
	u.dropWarm()
	for range min(warmMax, 16) { // seed the pool; the rest fills on demand
		u.warmUp()
	}
	if cb != nil {
		cb(n)
	}
}

// next returns up to n servers, round-robin, skipping expired credentials and
// recently failed servers (unless no healthy server is left).
func (u *upstream) next(n int) []serverConfig {
	u.mu.Lock()
	defer u.mu.Unlock()
	total := len(u.servers)
	if total == 0 {
		return nil
	}
	now := time.Now()
	if len(u.bad) > 0 {
		for k, until := range u.bad {
			if now.After(until) {
				delete(u.bad, k)
			}
		}
	}
	out := make([]serverConfig, 0, n)
	var failed []serverConfig
	for range total {
		if len(out) == n {
			break
		}
		sc := u.servers[u.idx%total]
		u.idx++
		if !sc.Expires.IsZero() && now.After(sc.Expires) {
			continue
		}
		if len(sc.Addr) == 0 {
			continue
		}
		if until, bad := u.bad[net.JoinHostPort(sc.Addr[0], strconv.Itoa(sc.Port))]; bad && now.Before(until) {
			if len(failed) < n {
				failed = append(failed, sc)
			}
			continue
		}
		out = append(out, sc)
	}
	if len(out) == 0 {
		return failed
	}
	return out
}

func (u *upstream) markBad(host string, port int) {
	if host == "" {
		return
	}
	u.mu.Lock()
	if u.bad == nil {
		u.bad = map[string]time.Time{}
	}
	u.bad[net.JoinHostPort(host, strconv.Itoa(port))] = time.Now().Add(badServerTTL)
	u.mu.Unlock()
}

func (u *upstream) count() int {
	u.mu.Lock()
	defer u.mu.Unlock()
	return len(u.servers)
}

// dial connects through an upstream proxy to host:port. On failure it asks the
// provider for fresh credentials (token expiry / 407) and retries once.
func (u *upstream) dial(hostPort string) (net.Conn, error) {
	conn, err := u.dialOnce(hostPort)
	if err == nil {
		return conn, nil
	}
	var se *connectStatusError
	if errors.As(err, &se) && se.code != http.StatusProxyAuthRequired && se.code != http.StatusUnauthorized {
		// the upstream answered but refused this target: refreshing creds won't help
		return nil, err
	}
	if u.tryRefresh() {
		return u.dialOnce(hostPort)
	}
	return nil, err
}

// dialOnce is dial without the refresh retry (also used for provider API calls
// routed through the tunnel, to avoid refresh recursion).
func (u *upstream) dialOnce(hostPort string) (net.Conn, error) {
	// A pooled TLS conn skips TCP+TLS (the biggest part of a cold request).
	if w := u.takeWarm(); w != nil {
		conn, err := connectThrough(w.conn, w.sc, hostPort, time.Now().Add(connectTimeout))
		if err == nil {
			return conn, nil
		}
		w.conn.Close()
		debugLog("warm conn %s failed (%v); dialing fresh", w.host, err)
	}
	var lastErr error
	for _, sc := range u.next(maxUpstream) {
		if sc.Port <= 0 || len(sc.Addr) == 0 {
			debugLog("skip server with empty addr/port")
			continue
		}
		host := sc.Addr[0]
		conn, err := u.dialFresh(sc, hostPort)
		if err != nil {
			debugLog("upstream %s:%d failed: %v", host, sc.Port, err)
			var se *connectStatusError
			if !errors.As(err, &se) {
				// transport failure: skip this server for a while (a 407/refusal is not health)
				u.markBad(host, sc.Port)
			}
			lastErr = err
			continue
		}
		u.warmUp() // keep the pool topped up for the next requests
		return conn, nil
	}
	if lastErr == nil {
		lastErr = errors.New("no upstream servers")
	}
	return nil, lastErr
}

// dialFresh opens TCP (+TLS for https upstreams) and sends CONNECT.
func (u *upstream) dialFresh(sc serverConfig, hostPort string) (net.Conn, error) {
	host := sc.Addr[0]
	raw, err := u.dialTCP(host, sc.Port)
	if err != nil {
		return nil, err
	}
	dl := time.Now().Add(connectTimeout) // one budget for TLS + CONNECT
	raw.SetDeadline(dl)
	conn := raw
	if !strings.EqualFold(sc.Protocol, "http") { // https/https: -> TLS to the proxy first
		tlsConn := tls.Client(raw, &tls.Config{ServerName: host, InsecureSkipVerify: sc.Insecure, ClientSessionCache: tlsCache})
		if err := tlsConn.Handshake(); err != nil {
			raw.Close()
			return nil, err
		}
		conn = tlsConn
	}
	out, err := connectThrough(conn, sc, hostPort, dl)
	if err != nil {
		conn.Close()
		return nil, err
	}
	return out, nil
}

// setDialer installs the custom-DNS dialer; safe while warm-up goroutines dial.
func (u *upstream) setDialer(f func(host, port string) (net.Conn, error)) {
	u.dialerMu.Lock()
	u.dialer = f
	u.dialerMu.Unlock()
}

func (u *upstream) dialTCP(host string, port int) (net.Conn, error) {
	u.dialerMu.Lock()
	d := u.dialer
	u.dialerMu.Unlock()
	if d != nil {
		return d(host, strconv.Itoa(port))
	}
	return net.DialTimeout("tcp", net.JoinHostPort(host, strconv.Itoa(port)), dialTimeout)
}

// connectThrough sends CONNECT for hostPort over an established upstream conn.
func connectThrough(conn net.Conn, sc serverConfig, hostPort string, deadline time.Time) (net.Conn, error) {
	conn.SetDeadline(deadline)
	req := "CONNECT " + hostPort + " HTTP/1.1\r\nHost: " + hostPort + "\r\n"
	if sc.Username != "" { // browsec free proxies need no auth
		auth := base64.StdEncoding.EncodeToString([]byte(sc.Username + ":" + sc.Password))
		req += "Proxy-Authorization: Basic " + auth + "\r\n"
	}
	// some free relays (workingvpn) reply 400 without it
	req += "Proxy-Connection: keep-alive\r\n\r\n"
	if _, err := conn.Write([]byte(req)); err != nil {
		return nil, err
	}
	br := bufio.NewReader(conn)
	code, err := readConnectStatus(br)
	if err != nil {
		return nil, err
	}
	if code != http.StatusOK {
		return nil, &connectStatusError{code}
	}
	conn.SetDeadline(time.Time{})
	if br.Buffered() > 0 { // rare: bytes already sent past the 200; splice them back in
		return &prefixConn{Conn: conn, r: io.MultiReader(io.LimitReader(br, int64(br.Buffered())), conn)}, nil
	}
	return conn, nil
}

// takeWarm pops the newest usable prefetched conn; expired ones are closed.
func (u *upstream) takeWarm() *warmConn {
	now := time.Now()
	var picked *warmConn
	u.warmMu.Lock()
	for len(u.warm) > 0 {
		w := u.warm[len(u.warm)-1]
		u.warm = u.warm[:len(u.warm)-1]
		if now.Sub(w.at) > warmTTL {
			w.conn.Close()
			continue
		}
		picked = &w
		break
	}
	u.warmMu.Unlock()
	if picked != nil {
		u.warmUp()
	}
	return picked
}

// warmUp tops the pool with one pre-handshaked conn in the background.
func (u *upstream) warmUp() {
	now := time.Now()
	u.warmMu.Lock()
	kept := u.warm[:0]
	for _, w := range u.warm {
		if now.Sub(w.at) > warmTTL {
			w.conn.Close()
		} else {
			kept = append(kept, w)
		}
	}
	u.warm = kept
	if len(u.warm)+u.warmFill >= warmMax {
		u.warmMu.Unlock()
		return
	}
	u.warmFill++
	gen := u.warmGen
	u.warmMu.Unlock()
	go func() {
		w := u.dialWarm(gen)
		u.warmMu.Lock()
		u.warmFill--
		if w != nil {
			if len(u.warm) < warmMax && u.warmGen == gen {
				u.warm = append(u.warm, *w)
			} else {
				w.conn.Close()
			}
		}
		u.warmMu.Unlock()
	}()
}

func (u *upstream) dialWarm(gen uint64) *warmConn {
	for _, sc := range u.next(1) {
		if sc.Port <= 0 || len(sc.Addr) == 0 {
			continue
		}
		host := sc.Addr[0]
		raw, err := u.dialTCP(host, sc.Port)
		if err != nil {
			u.markBad(host, sc.Port)
			continue
		}
		conn := raw
		if !strings.EqualFold(sc.Protocol, "http") {
			tlsConn := tls.Client(raw, &tls.Config{ServerName: host, InsecureSkipVerify: sc.Insecure, ClientSessionCache: tlsCache})
			tlsConn.SetDeadline(time.Now().Add(connectTimeout))
			if err := tlsConn.Handshake(); err != nil {
				raw.Close()
				u.markBad(host, sc.Port)
				continue
			}
			tlsConn.SetDeadline(time.Time{})
			conn = tlsConn
		}
		u.warmMu.Lock()
		stale := u.warmGen != gen
		u.warmMu.Unlock()
		if stale {
			conn.Close()
			return nil
		}
		return &warmConn{conn: conn, sc: sc, host: host, at: time.Now()}
	}
	return nil
}

func (u *upstream) dropWarm() {
	u.warmMu.Lock()
	for _, w := range u.warm {
		w.conn.Close()
	}
	u.warm = nil
	u.warmGen++
	u.warmMu.Unlock()
}

// tryRefresh refetches server credentials from the installed provider refresher.
// Concurrent callers share one refresh: after a success nobody refetches for 10s,
// after a failure nobody retries for 2s.
func (u *upstream) tryRefresh() bool {
	u.refreshMu.Lock()
	defer u.refreshMu.Unlock()
	u.mu.Lock()
	elapsed := time.Since(u.refreshAt)
	if u.refreshOK && elapsed < 10*time.Second {
		u.mu.Unlock()
		return true // creds were just refreshed; caller retries with the new list
	}
	if !u.refreshOK && !u.refreshAt.IsZero() && elapsed < 2*time.Second {
		u.mu.Unlock()
		return false
	}
	f := u.refresher
	u.mu.Unlock()
	if f == nil {
		return false
	}
	ctx, cancel := context.WithTimeout(context.Background(), 25*time.Second)
	defer cancel()
	servers, err := f(ctx)
	ok := err == nil && len(servers) > 0
	u.mu.Lock()
	u.refreshAt = time.Now()
	u.refreshOK = ok
	u.mu.Unlock()
	if !ok {
		debugLog("upstream refresh failed: %v", err)
		return false
	}
	debugLog("upstream refreshed: %d servers", len(servers))
	u.swap(servers) // resets refresh bookkeeping, so re-stamp it
	u.mu.Lock()
	u.refreshAt = time.Now()
	u.refreshOK = true
	u.mu.Unlock()
	return true
}

// prefixConn prepends buffered bytes read during the CONNECT handshake.
type prefixConn struct {
	net.Conn
	r io.Reader
}

func (p *prefixConn) Read(b []byte) (int, error) { return p.r.Read(b) }

func (p *prefixConn) CloseWrite() error {
	if cw, ok := p.Conn.(interface{ CloseWrite() error }); ok {
		return cw.CloseWrite()
	}
	return p.Conn.Close()
}

// readConnectStatus parses the CONNECT response status code and drains headers.
func readConnectStatus(br *bufio.Reader) (int, error) {
	line, err := br.ReadString('\n')
	if err != nil {
		return 0, err
	}
	parts := strings.Fields(strings.TrimSpace(line))
	if len(parts) < 2 || !strings.HasPrefix(parts[0], "HTTP/") {
		return 0, fmt.Errorf("bad status line %q", line)
	}
	var code int
	if _, err := fmt.Sscanf(parts[1], "%d", &code); err != nil {
		return 0, fmt.Errorf("bad status line %q", line)
	}
	for {
		h, err := br.ReadString('\n')
		if err != nil {
			return 0, err
		}
		if strings.TrimSpace(h) == "" {
			break
		}
	}
	return code, nil
}

// ---- Local combined HTTP + SOCKS5 proxy server ----

type proxyServer struct {
	up     *upstream
	addr   string
	dnsMu  sync.Mutex
	dnsIP  string // custom resolver; "" = system default
	connMu sync.Mutex
	conns  map[net.Conn]struct{}
	ln     net.Listener
	closed bool // permanent shutdown; no new listener/connections allowed
	paused bool // stopped via TUI; can be resumed
}

func (p *proxyServer) serve() error {
	ln, err := net.Listen("tcp", p.addr)
	if err != nil {
		return err
	}
	// headless mode has no TUI restartListener to wire the custom-DNS dialer
	if p.up != nil {
		p.up.setDialer(p.dialHost)
	}
	log.Printf("listening on %s (HTTP + SOCKS5)", p.addr)
	p.serveOn(ln)
	return nil
}

func (p *proxyServer) serveOn(ln net.Listener) {
	p.setListener(ln)
	p.acceptLoop(ln)
}

// setListener records the active listener and marks the proxy accepting conns.
func (p *proxyServer) setListener(ln net.Listener) {
	p.connMu.Lock()
	p.ln = ln
	p.paused = false
	p.connMu.Unlock()
}

// stopListener stops accepting and closes all live connections without
// permanently shutting the server down; startTunnel can bind a new listener.
func (p *proxyServer) stopListener() {
	p.connMu.Lock()
	p.paused = true
	ln := p.ln
	p.ln = nil
	if ln != nil {
		ln.Close()
	}
	for c := range p.conns {
		c.Close()
	}
	p.connMu.Unlock()
}

// shutdown stops accepting and closes all live connections permanently.
func (p *proxyServer) shutdown() {
	p.connMu.Lock()
	p.closed = true
	p.paused = true
	if p.ln != nil {
		p.ln.Close()
		p.ln = nil
	}
	for c := range p.conns {
		c.Close()
	}
	p.connMu.Unlock()
}

// acceptLoop runs on one listener; the TUI swaps listeners by closing the old one.
// Transient accept errors (e.g. fd exhaustion under load) must not kill the proxy.
func (p *proxyServer) acceptLoop(ln net.Listener) {
	for {
		conn, err := ln.Accept()
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				return
			}
			debugLog("accept: %v", err)
			time.Sleep(50 * time.Millisecond)
			continue
		}
		go p.handle(conn)
	}
}

// setDNS hot-swaps the resolver used for dialing; safe mid-flight.
func (p *proxyServer) setDNS(ip string) {
	p.dnsMu.Lock()
	p.dnsIP = ip
	p.dnsMu.Unlock()
}

// dialHost resolves via the custom resolver when one is set, then dials.
func (p *proxyServer) dialHost(host, port string) (net.Conn, error) {
	p.dnsMu.Lock()
	ip := p.dnsIP
	p.dnsMu.Unlock()
	if ip == "" {
		return net.DialTimeout("tcp", net.JoinHostPort(host, port), dialTimeout)
	}
	r := &net.Resolver{PreferGo: true, Dial: func(ctx context.Context, network, address string) (net.Conn, error) {
		var d net.Dialer
		return d.DialContext(ctx, network, net.JoinHostPort(ip, "53"))
	}}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	addrs, err := r.LookupHost(ctx, host)
	if err != nil {
		return nil, err
	}
	var lastErr error
	for _, a := range addrs {
		c, err := net.DialTimeout("tcp", net.JoinHostPort(a, port), dialTimeout)
		if err == nil {
			return c, nil
		}
		lastErr = err
	}
	return nil, lastErr
}

func (p *proxyServer) handle(conn net.Conn) {
	p.connMu.Lock()
	if p.closed || p.paused {
		p.connMu.Unlock()
		conn.Close()
		return
	}
	if p.conns == nil {
		p.conns = make(map[net.Conn]struct{})
	}
	p.conns[conn] = struct{}{}
	p.connMu.Unlock()
	defer func() {
		p.connMu.Lock()
		delete(p.conns, conn)
		p.connMu.Unlock()
		conn.Close()
	}()
	br := bufio.NewReader(conn)
	// a local client that connects and never speaks must not hold a goroutine forever
	conn.SetReadDeadline(time.Now().Add(clientTimeout))
	first, err := br.Peek(1)
	if err != nil {
		return
	}
	if first[0] == 0x05 { // SOCKS5 greeting
		p.socks5(conn, br)
		return
	}
	p.httpProxy(conn, br)
}

// clientSide returns conn with any bytes buffered during handshake parsing
// spliced back in front of it (clients may pipeline data after CONNECT).
func clientSide(conn net.Conn, br *bufio.Reader) net.Conn {
	if br.Buffered() == 0 {
		return conn
	}
	return &prefixConn{Conn: conn, r: io.MultiReader(io.LimitReader(br, int64(br.Buffered())), conn)}
}

// httpProxy handles CONNECT and absolute-URI plain HTTP requests.
func (p *proxyServer) httpProxy(conn net.Conn, br *bufio.Reader) {
	req, err := http.ReadRequest(br)
	if err != nil {
		return
	}
	conn.SetReadDeadline(time.Time{})
	if req.Method == http.MethodConnect {
		host := req.URL.Host
		if !strings.Contains(host, ":") {
			host += ":443"
		}
		up, err := p.up.dial(host)
		if err != nil {
			httpError(conn, http.StatusBadGateway, err.Error())
			return
		}
		defer up.Close()
		if _, err := conn.Write([]byte("HTTP/1.1 200 Connection Established\r\n\r\n")); err != nil {
			return
		}
		relay(clientSide(conn, br), up)
		return
	}
	if !req.URL.IsAbs() {
		httpError(conn, http.StatusBadRequest, "only absolute-URI or CONNECT supported")
		return
	}
	if strings.ToLower(req.URL.Scheme) != "http" {
		httpError(conn, http.StatusBadRequest, "https requires CONNECT")
		return
	}
	host := req.Host
	if !strings.Contains(host, ":") {
		host += ":80"
	}
	up, err := p.up.dial(host)
	if err != nil {
		httpError(conn, http.StatusBadGateway, err.Error())
		return
	}
	defer up.Close()
	// single request/response: make the origin close so io.Copy ends, and never
	// leak the client's proxy credentials to the origin
	req.Header.Del("Proxy-Authorization")
	req.Header.Del("Proxy-Connection")
	req.Header.Del("Keep-Alive")
	req.Close = true
	req.URL.Scheme = ""
	req.URL.Host = ""
	dl := time.Now().Add(2 * time.Minute)
	up.SetDeadline(dl)
	conn.SetWriteDeadline(dl)
	if err := req.Write(up); err != nil {
		return
	}
	io.Copy(conn, up)
}

func httpError(conn net.Conn, code int, msg string) {
	fmt.Fprintf(conn, "HTTP/1.1 %d %s\r\nContent-Type: text/plain\r\nContent-Length: %d\r\n\r\n%s",
		code, http.StatusText(code), len(msg), msg)
}

// relay copies bidirectionally; on EOF it half-closes the peer (CloseWrite) so a
// side that only shutdown its write half still receives the full response.
func relay(a, b net.Conn) {
	var wg sync.WaitGroup
	wg.Add(2)
	go func() { defer wg.Done(); io.Copy(b, a); closeWrite(b) }()
	go func() { defer wg.Done(); io.Copy(a, b); closeWrite(a) }()
	done := make(chan struct{})
	go func() { wg.Wait(); close(done) }()
	select {
	case <-done:
	case <-time.After(2 * time.Minute): // one side never closed; handler defers close both
	}
}

func closeWrite(c net.Conn) {
	if cw, ok := c.(interface{ CloseWrite() error }); ok {
		cw.CloseWrite()
		return
	}
	c.Close()
}

// socks5 implements a minimal no-auth local SOCKS5 server (CONNECT only).
func (p *proxyServer) socks5(conn net.Conn, br *bufio.Reader) {
	hdr := make([]byte, 2) // VER NMETHODS
	if _, err := io.ReadFull(br, hdr); err != nil || hdr[0] != 0x05 {
		return
	}
	methods := make([]byte, hdr[1])
	if _, err := io.ReadFull(br, methods); err != nil {
		return
	}
	if _, err := conn.Write([]byte{0x05, 0x00}); err != nil { // no auth
		return
	}
	head := make([]byte, 4) // VER CMD RSV ATYP
	if _, err := io.ReadFull(br, head); err != nil {
		return
	}
	if head[1] != 0x01 { // only CONNECT
		socksReply(conn, 0x07)
		return
	}
	var host string
	switch head[3] {
	case 0x01: // IPv4
		b := make([]byte, 4)
		if _, err := io.ReadFull(br, b); err != nil {
			return
		}
		host = net.IP(b).String()
	case 0x03: // domain
		l := make([]byte, 1)
		if _, err := io.ReadFull(br, l); err != nil {
			return
		}
		b := make([]byte, l[0])
		if _, err := io.ReadFull(br, b); err != nil {
			return
		}
		host = string(b)
	case 0x04: // IPv6
		b := make([]byte, 16)
		if _, err := io.ReadFull(br, b); err != nil {
			return
		}
		host = net.IP(b).String()
	default:
		socksReply(conn, 0x08)
		return
	}
	portB := make([]byte, 2)
	if _, err := io.ReadFull(br, portB); err != nil {
		return
	}
	conn.SetReadDeadline(time.Time{})
	hostPort := net.JoinHostPort(host, strconv.Itoa(int(binary.BigEndian.Uint16(portB))))
	up, err := p.up.dial(hostPort)
	if err != nil {
		socksReply(conn, 0x01) // general failure
		return
	}
	defer up.Close()
	if _, err := conn.Write([]byte{0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0}); err != nil {
		return
	}
	relay(clientSide(conn, br), up)
}

func socksReply(conn net.Conn, rep byte) {
	conn.Write([]byte{0x05, rep, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
}

// ---- main ----

type appConfig struct {
	Listen   string `json:"listen"`
	DNS      string `json:"dns"`      // custom resolver IP for outbound dials (empty = system)
	State    string `json:"state"`    // tunnel state: running | stopped
	Provider string `json:"provider"` // see providerOrder in main()
	Region   string `json:"region"`   // 'optimal', 'list', or region code
	Token    string `json:"token"`    // veepn premium magic token (empty = free)

	// Static provider data (all optional; previously embedded JSON files):
	//   browsec: {version, countries, recommended_countries} — fallback when the live API fails
	//   1vpn:    {cities: [{code, city, country, cc, hosts}]}
	//   planet:  [{id, key, title, cc}]
	//   turbo:   [{city, cc, host, ip}]
	//   vpnly:   [{city, cc, host, port, proto, user, pass}]
	Browsec *browsecList  `json:"browsec"`
	OneVPN  *oneVpnList   `json:"1vpn"`
	Planet  []planetPool  `json:"planet"`
	Turbo   []turboServer `json:"turbo"`
	Vpnly   []vpnlyServer `json:"vpnly"`

	// Urban VPN / 1ClickVPN token cache and 429 cooldown, written automatically.
	Urban    *urbanState `json:"urban,omitempty"`
	OneClick *urbanState `json:"1click,omitempty"`
}

func (c appConfig) oneVpnCities() []oneVpnCity {
	if c.OneVPN == nil {
		return nil
	}
	return c.OneVPN.Cities
}

const defaultConfigName = "config.json"

// debugLog writes to okvpn.log next to the exe; never fails the caller.
var debugLogMu sync.Mutex

func debugLog(format string, args ...any) {
	debugLogMu.Lock()
	defer debugLogMu.Unlock()
	dir := "."
	if exe, err := os.Executable(); err == nil {
		dir = filepath.Dir(exe)
	}
	f, err := os.OpenFile(filepath.Join(dir, "okvpn.log"), os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return
	}
	defer f.Close()
	fmt.Fprintf(f, time.Now().Format("15:04:05 ")+" "+format+"\n", args...)
}

// configFilePath returns the config file path: an explicit -config path wins,
// otherwise ./config.json, then the exe dir (also the bootstrap target).
func configFilePath(path, exeDir string) string {
	if path != "" {
		return path
	}
	for _, p := range []string{defaultConfigName, filepath.Join(exeDir, defaultConfigName)} {
		if _, err := os.Stat(p); err == nil {
			return p
		}
	}
	return filepath.Join(exeDir, defaultConfigName)
}

// loadConfig returns defaults, overridden by the JSON file if present.
// No -config flag: use ./config.json, then the exe dir; first run
// without any file writes a template there and exits.
func loadConfig(path, exeDir string) (appConfig, bool, error) {
	cfg := appConfig{Listen: "127.0.0.1:10780", Region: "optimal", State: stateRunning}
	p := configFilePath(path, exeDir)
	b, err := os.ReadFile(p)
	if err != nil {
		if path == "" && os.IsNotExist(err) {
			return cfg, true, nil // nothing found -> bootstrap
		}
		return cfg, false, err
	}
	if err := json.Unmarshal(b, &cfg); err != nil {
		return cfg, false, fmt.Errorf("config %s: %w", p, err)
	}
	cfg.DNS = strings.TrimSpace(cfg.DNS)
	if cfg.DNS != "" && net.ParseIP(cfg.DNS) == nil {
		return cfg, false, fmt.Errorf("config %s: invalid dns IP %q", p, cfg.DNS)
	}
	cfg.State = strings.ToLower(strings.TrimSpace(cfg.State))
	if cfg.State == "" {
		cfg.State = stateRunning
	}
	if cfg.State != stateRunning && cfg.State != stateStopped {
		return cfg, false, fmt.Errorf("config %s: invalid state %q (use running or stopped)", p, cfg.State)
	}
	return fillDefaults(cfg), false, nil
}

// updateConfigFields rewrites top-level JSON keys in the config file,
// preserving every other field (provider caches, static lists, unknown keys).
// The write is atomic (temp file + rename) so a crash cannot truncate the config.
var configWriteMu sync.Mutex

func updateConfigFields(path string, updates map[string]any) error {
	configWriteMu.Lock()
	defer configWriteMu.Unlock()
	raw, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	m := map[string]any{}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	if err := dec.Decode(&m); err != nil {
		return fmt.Errorf("config %s: %w", path, err)
	}
	for k, v := range updates {
		m[k] = v
	}
	out, err := json.MarshalIndent(m, "", "  ")
	if err != nil {
		return err
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, append(out, '\n'), 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

func fillDefaults(cfg appConfig) appConfig {
	if cfg.Listen == "" {
		cfg.Listen = "127.0.0.1:10780"
	}
	if cfg.State == "" {
		cfg.State = stateRunning
	}
	if cfg.Provider == "" {
		cfg.Provider = "auto"
	}
	if cfg.Region == "" {
		cfg.Region = "optimal"
	}
	return cfg
}

var defaultVpnlyServers = []vpnlyServer{
	{CC: "us", City: "Chicago", Host: "us-hub.freeruproxy.ink", Port: 443, Proto: "https", User: "openproxy", Pass: "685ce62bfdf0d359"},
	{CC: "nl", City: "Amsterdam", Host: "nl-hub.freeruproxy.ink", Port: 443, Proto: "https", User: "openproxy", Pass: "2ad5c3cece9f19f6"},
}

var defaultPlanetPools = []planetPool{
	{ID: 68, Key: "nl_free_pool", Title: "Netherlands - Free", CC: "nl"},
	{ID: 54, Key: "de_free_pool", Title: "Germany - Free", CC: "de"},
	{ID: 155, Key: "jp_free_pool", Title: "Japan - Free", CC: "jp"},
	{ID: 53, Key: "us_ny_free_pool", Title: "USA New York - Free", CC: "us"},
	{ID: 57, Key: "us_free_pool", Title: "USA Portland - Free", CC: "us"},
	{ID: 59, Key: "gb_free_pool", Title: "United Kingdom - Free", CC: "gb"},
	{ID: 56, Key: "fr_free_pool", Title: "France - Free", CC: "fr"},
}

// writeConfigTemplate creates a starter config next to the exe and returns its path.
func writeConfigTemplate(exeDir string) (string, error) {
	target := filepath.Join(exeDir, defaultConfigName)
	tpl, err := json.MarshalIndent(appConfig{
		Listen: "127.0.0.1:10780", DNS: "", State: stateRunning, Provider: "auto", Region: "optimal", Token: "",
		OneVPN: &oneVpnList{Cities: []oneVpnCity{}}, Planet: defaultPlanetPools, Turbo: []turboServer{}, Vpnly: defaultVpnlyServers,
	}, "", "  ")
	if err != nil {
		return "", err
	}
	return target, os.WriteFile(target, append(tpl, '\n'), 0o600)
}

// premiumLogin exchanges a VeePN magic token (order.veepn.com success page) for a
// premium session: POST /v3/registration/magic-token/ on zorvian.com.
func premiumLogin(api *apiClient, ctx context.Context, token string) error {
	api.premium = true
	data, code, err := api.call(ctx, http.MethodPost, "/v3/registration/magic-token/", map[string]any{
		"udid": api.udid, "appVersion": appVersion, "platform": "chrome",
		"platformVersion": uaString, "timeZone": timeZone, "deviceName": deviceName,
		"token": token,
	}, false)
	if err != nil {
		return err
	}
	if code != http.StatusOK {
		return fmt.Errorf("magic-token: status %d: %s (token expired? valid 30 min after purchase page)", code, truncate(data, 200))
	}
	var toks struct {
		Access  string `json:"access"`
		Refresh string `json:"refresh"`
	}
	if err := json.Unmarshal(data, &toks); err != nil || toks.Access == "" {
		return fmt.Errorf("magic-token: bad response: %s", truncate(data, 200))
	}
	api.mu.Lock()
	api.token = toks.Access
	api.refresh = toks.Refresh
	api.expiry = time.Now().Add(12 * time.Hour)
	api.mu.Unlock()
	debugLog("premium session established")
	return nil
}

// providerOrder is the display order in the TUI and the -provider flag help.
var providerOrder = []string{
	"veepn", "browsec", "urban", "1click", "green", "1vpn",
	"mango", "planet", "vpnly", "uvpn", "workingvpn", "turbo", "zippa", "touchvpn",
}

// uiInit carries the provider set from startup into the TUI.
type uiInit struct {
	providers map[string]provider
	order     []string
	provider  string
	region    string
	premium   bool
	cfgPath   string // config file to persist target/listen changes to
}

// runProxy starts serving: TUI blocks until the user quits, headless blocks until a
// signal; both shut the listener and live connections down cleanly.
func runProxy(ctx context.Context, ps *proxyServer, cfg appConfig, up *upstream, ui uiInit, noTUI bool) {
	if !noTUI {
		runTUI(ctx, ps, cfg, up, ui)
		return
	}
	if cfg.State == stateStopped {
		log.Println("tunnel stopped (state=stopped); waiting for signal")
		<-ctx.Done()
		log.Println("shutting down...")
		log.Println("bye")
		return
	}
	errCh := make(chan error, 1)
	go func() { errCh <- ps.serve() }()
	select {
	case <-ctx.Done():
		log.Println("shutting down...")
		ps.shutdown()
		<-errCh
		log.Println("bye")
	case err := <-errCh:
		if err != nil {
			log.Fatalf("listen: %v", err)
		}
	}
}

func main() {
	configPath := flag.String("config", "", "path to JSON config file")
	listen := flag.String("listen", "", "local proxy listen address (overrides config)")
	dns := flag.String("dns", "", "custom DNS resolver IP for outbound dials (overrides config; empty = system)")
	providerFlag := flag.String("provider", "", "auto (probe all, pick fastest working) or <provider>[/<region>]: "+strings.Join(providerOrder, " | ")+" (overrides config)")
	region := flag.String("region", "", "region to connect to, 'list', or <provider>/<region> (overrides config)")
	magicToken := flag.String("token", "", "veepn premium magic token (overrides config)")
	check := flag.Bool("check", false, "probe every provider and print which ones work, then exit")
	noTUI := flag.Bool("no-tui", false, "run headless (no interactive UI)")
	showVersion := flag.Bool("version", false, "print version and exit")
	flag.Parse()
	if *showVersion {
		fmt.Printf("okvpn %s\n", version)
		return
	}
	log.SetFlags(log.LstdFlags)

	exeDir := "."
	if exe, err := os.Executable(); err == nil {
		exeDir = filepath.Dir(exe)
	}
	cfg, bootstrap, cfgErr := loadConfig(*configPath, exeDir)
	cfgPath := configFilePath(*configPath, exeDir)
	if cfgErr != nil {
		log.Fatalf("config: %v", cfgErr)
	}
	if bootstrap && *configPath == "" {
		p, err := writeConfigTemplate(exeDir)
		if err != nil {
			log.Fatalf("write config template: %v", err)
		}
		log.Printf("no config found; created %s — edit it (listen/provider/region/token) and run again", p)
		return
	}
	if *listen != "" {
		cfg.Listen = *listen
	}
	if *dns != "" {
		if net.ParseIP(*dns) == nil {
			log.Fatalf("dns: invalid IP %q", *dns)
		}
		cfg.DNS = *dns
	}
	if *magicToken != "" {
		cfg.Token = *magicToken
	}
	targetProvider, targetRegion, terr := resolveTarget(cfg, *providerFlag, *region)
	if terr != nil {
		log.Fatalf("target: %v", terr)
	}
	cfg.Provider, cfg.Region = targetProvider, targetRegion

	udid, err := randomUDID()
	if err != nil {
		log.Fatalf("udid: %v", err)
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	api := newAPIClient()
	api.udid = udid

	premium := cfg.Token != ""
	if premium {
		if err := premiumLogin(api, ctx, cfg.Token); err != nil {
			log.Fatalf("premium: %v", err)
		}
		log.Println("premium session established")
	}

	up := &upstream{}
	// one proxyServer owns the listener and the custom-DNS dialer; wire both
	// before the first upstream swap so warm-up dials also use the config DNS
	ps := &proxyServer{up: up, addr: cfg.Listen}
	ps.setDNS(cfg.DNS)
	up.setDialer(ps.dialHost)
	saveUrbanState := func(key string) func(urbanState) {
		return func(st urbanState) {
			if err := updateConfigFields(cfgPath, map[string]any{key: st}); err != nil {
				debugLog("save %s state: %v", key, err)
			}
		}
	}
	urbanProv := newUrbanProvider(up)
	urbanProv.loadState(cfg.Urban)
	urbanProv.setStateSaver(saveUrbanState("urban"))
	oneClickProv := new1ClickProvider(up)
	oneClickProv.loadState(cfg.OneClick)
	oneClickProv.setStateSaver(saveUrbanState("1click"))
	provs := map[string]provider{
		"veepn":      &veepnProvider{api: api},
		"browsec":    &browsecProvider{via: up, fallback: cfg.Browsec},
		"urban":      urbanProv,
		"1click":     oneClickProv,
		"green":      &greenVPNProvider{via: up},
		"1vpn":       &oneVpnProvider{cities: cfg.oneVpnCities()},
		"mango":      &mangoProvider{via: up},
		"planet":     &planetProvider{via: up, pools: cfg.Planet},
		"vpnly":      &vpnlyProvider{servers: cfg.Vpnly},
		"uvpn":       &uvpnProvider{via: up},
		"workingvpn": &workingVPNProvider{via: up},
		"turbo":      newTurboProvider(cfg.Turbo),
		"zippa":      &zippaProvider{via: up},
		"touchvpn":   &touchVPNProvider{via: up},
	}
	order := append([]string(nil), providerOrder...)
	if *check {
		if !runChecksDialer(ctx, provs, order, ps.dialHost) {
			os.Exit(1)
		}
		return
	}
	var autoPick checkResult
	if cfg.Provider == autoProvider {
		log.Printf("auto: probing %d providers...", len(order))
		bestName, best, results, ok := autoSelectProvider(ctx, provs, order, ps.dialHost, autoCheckTimeout)
		for _, name := range order {
			r, got := results[name]
			if !got {
				continue
			}
			if r.OK {
				log.Printf("auto: %-11s OK   %-8s %s", name, r.Region, r.Latency.Round(10*time.Millisecond))
			} else {
				log.Printf("auto: %-11s FAIL %-8s %s", name, r.Region, truncate([]byte(r.Detail), 80))
			}
		}
		if !ok {
			log.Fatalf("auto: no working provider found (tried: %s)", strings.Join(order, ", "))
		}
		best.Provider = bestName
		autoPick = best
		cfg.Provider, cfg.Region = bestName, best.Region
		log.Printf("auto: selected %s/%s (%s)", bestName, best.Region, best.Latency.Round(time.Millisecond))
	}
	prov := provs[cfg.Provider]
	if prov == nil {
		log.Fatalf("unknown provider %q (options: auto, %s)", cfg.Provider, strings.Join(order, ", "))
	}
	log.Printf("target %s/%s", cfg.Provider, cfg.Region)

	if cfg.Region == "list" && autoPick.Provider == "" {
		regs, err := prov.Regions(ctx)
		if err != nil {
			log.Fatalf("regions: %v", err)
		}
		fmt.Printf("%s regions:\n", prov.Name())
		for _, r := range regs {
			fmt.Printf("  %-10s %-24s %s\n", r.ID, r.Name, r.Country)
		}
		return
	}

	var chosen regionInfo
	switch {
	case autoPick.Provider != "":
		chosen = regionInfo{ID: autoPick.Region, Name: autoPick.RegionName, Country: ""}
	case cfg.Region == "optimal":
		chosen, err = prov.DefaultRegion(ctx)
		if err != nil {
			log.Fatalf("optimal region: %v", err)
		}
	default:
		regs, rerr := prov.Regions(ctx)
		if rerr != nil {
			log.Fatalf("regions: %v", rerr)
		}
		found := false
		for _, r := range regs {
			if r.ID == cfg.Region {
				chosen = r
				found = true
				break
			}
		}
		if !found {
			def, derr := prov.DefaultRegion(ctx)
			if derr != nil {
				log.Fatalf("region %q not found for %s (use -region list)", cfg.Region, prov.Name())
			}
			log.Printf("region %q not found for %s (use -region list); falling back to %s", cfg.Region, prov.Name(), def.ID)
			chosen = def
		}
	}

	servers, err := prov.Servers(ctx, chosen.ID)
	if err != nil {
		log.Fatalf("server list: %v", err)
	}
	up.swap(servers)
	regionID := chosen.ID
	up.setRefresher(func(c context.Context) ([]serverConfig, error) { return prov.Servers(c, regionID) })
	log.Printf("provider=%s region=%s (%s), %d upstream servers", prov.Name(), chosen.ID, chosen.Name, up.count())
	runProxy(ctx, ps, cfg, up, uiInit{providers: provs, order: order, provider: prov.Name(), region: regionID, premium: premium, cfgPath: cfgPath}, *noTUI)
}
