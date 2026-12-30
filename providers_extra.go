package main

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	cryptorand "crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"sync"
	"time"
)

// ---- Green VPN (green-vpn.app; runtime creds XOR-obfuscated in /api/servers?iid=; HTTPS proxy) ----

const greenObfKey = "GrnV!2026#px"

type greenServer struct {
	ID      string `json:"id"`
	Name    string `json:"name"`
	City    string `json:"city"`
	CC      string `json:"cc"`
	DHost   string `json:"dhost"`
	DPort   int    `json:"dport"`
	TLSHost string `json:"tls_host"`
	TLSPort int    `json:"tls_port"`
	Free    bool   `json:"free"`
	Pro     bool   `json:"pro"`
}

type greenConfig struct {
	PX      string        `json:"px"`
	Servers []greenServer `json:"servers"`
}

type greenVPNProvider struct {
	mu      sync.Mutex
	via     *upstream
	cache   *greenConfig
	user    string
	pass    string
	cacheAt time.Time
}

func (p *greenVPNProvider) Name() string { return "green" }

func greenDecodePX(b64 string) (string, string) {
	raw, err := base64.StdEncoding.DecodeString(b64)
	if err != nil {
		return "", ""
	}
	for i := range raw {
		raw[i] ^= greenObfKey[i%len(greenObfKey)]
	}
	u, pw, ok := strings.Cut(string(raw), ":")
	if !ok {
		return "", ""
	}
	return u, pw
}

func (p *greenVPNProvider) load(ctx context.Context) (*greenConfig, string, string, error) {
	p.mu.Lock()
	if p.cache != nil && time.Since(p.cacheAt) < 20*time.Minute {
		c, u, pw := p.cache, p.user, p.pass
		p.mu.Unlock()
		return c, u, pw, nil
	}
	p.mu.Unlock()
	iid, _ := randomUDID()
	data, code, err := fetchJSON(ctx, p.via, http.MethodGet, "https://green-vpn.app/api/servers?iid="+url.QueryEscape(iid), http.Header{"Accept": []string{"application/json"}}, nil)
	if err != nil {
		return nil, "", "", err
	}
	if code != http.StatusOK {
		return nil, "", "", fmt.Errorf("green: status %d: %s", code, truncate(data, 150))
	}
	var c greenConfig
	if err := json.Unmarshal(data, &c); err != nil || len(c.Servers) == 0 {
		return nil, "", "", fmt.Errorf("green: bad server list: %s", truncate(data, 150))
	}
	u, pw := greenDecodePX(c.PX)
	if u == "" {
		return nil, "", "", errors.New("green: missing proxy credentials in response")
	}
	p.mu.Lock()
	p.cache, p.user, p.pass, p.cacheAt = &c, u, pw, time.Now()
	p.mu.Unlock()
	debugLog("green: %d servers", len(c.Servers))
	return &c, u, pw, nil
}

func (p *greenVPNProvider) freeServers(c *greenConfig) []greenServer {
	out := make([]greenServer, 0, 4)
	for _, s := range c.Servers {
		if s.ID == "auto" || (s.Free && !s.Pro) {
			out = append(out, s)
		}
	}
	return out
}

func (p *greenVPNProvider) Regions(ctx context.Context) ([]regionInfo, error) {
	c, _, _, err := p.load(ctx)
	if err != nil {
		return nil, err
	}
	var out []regionInfo
	for _, s := range p.freeServers(c) {
		name := s.Name
		if name == "" {
			name = s.City
		}
		cc := strings.ToUpper(s.CC)
		if s.ID == "auto" {
			cc = ""
		}
		out = append(out, regionInfo{ID: s.ID, Name: name, Country: cc})
	}
	return out, nil
}

func (p *greenVPNProvider) Servers(ctx context.Context, region string) ([]serverConfig, error) {
	c, u, pw, err := p.load(ctx)
	if err != nil {
		return nil, err
	}
	for _, s := range p.freeServers(c) {
		if s.ID != region {
			continue
		}
		sc := serverConfig{Username: u, Password: pw, Region: region, Name: s.Name}
		if s.TLSHost != "" && s.TLSPort > 0 {
			sc.Protocol, sc.Addr, sc.Port = "https", []string{s.TLSHost}, s.TLSPort
		} else if s.DHost != "" && s.DPort > 0 {
			sc.Protocol, sc.Addr, sc.Port = "http", []string{s.DHost}, s.DPort
		} else {
			return nil, fmt.Errorf("green: server %q has no usable host", region)
		}
		return []serverConfig{sc}, nil
	}
	return nil, fmt.Errorf("green: region %q not found", region)
}

func (p *greenVPNProvider) DefaultRegion(ctx context.Context) (regionInfo, error) {
	return regionInfo{ID: "auto", Name: "Auto · Fastest"}, nil
}

// ---- 1VPN (free host list from config "1vpn" section; HTTPS proxy on :443 with shared free creds) ----

type oneVpnCity struct {
	Code    string   `json:"code"`
	City    string   `json:"city"`
	Country string   `json:"country"`
	CC      string   `json:"cc"`
	Hosts   []string `json:"hosts"`
}

type oneVpnList struct {
	Cities []oneVpnCity `json:"cities"`
}

type oneVpnProvider struct {
	cities []oneVpnCity
}

func (p *oneVpnProvider) Name() string { return "1vpn" }

func (p *oneVpnProvider) Regions(_ context.Context) ([]regionInfo, error) {
	out := make([]regionInfo, 0, len(p.cities))
	for _, c := range p.cities {
		out = append(out, regionInfo{ID: c.Code, Name: c.City, Country: strings.ToUpper(c.CC)})
	}
	if len(out) == 0 {
		return nil, errors.New(`1vpn: no cities configured (add "1vpn": {"cities": [...]} to config)`)
	}
	return out, nil
}

func (p *oneVpnProvider) Servers(_ context.Context, region string) ([]serverConfig, error) {
	for _, c := range p.cities {
		if c.Code != region {
			continue
		}
		out := make([]serverConfig, 0, len(c.Hosts))
		for _, h := range c.Hosts {
			out = append(out, serverConfig{
				Protocol: "https", Port: 443, Addr: []string{h},
				Username: "a2epfq5ugq0u", Password: "ptkx3fqg6v7n",
				Region: region, Name: c.City,
			})
		}
		return out, nil
	}
	return nil, fmt.Errorf("1vpn: region %q not found", region)
}

func (p *oneVpnProvider) DefaultRegion(ctx context.Context) (regionInfo, error) {
	regs, err := p.Regions(ctx)
	if err != nil {
		return regionInfo{}, err
	}
	return regs[0], nil
}

// ---- Mango VPN (server list from public gist fallback; HTTPS proxy; gost creds) ----

const (
	mangoServersURL = "https://gist.githubusercontent.com/green201-bit/3a3ac207c03f77d947abe66ad759bb34/raw/servers.txt"
	mangoUser       = "admin"
	mangoPass       = "gost_vpn_secret"
)

type mangoServer struct {
	ID        string `json:"id"`
	Name      string `json:"name"`
	Host      string `json:"host"`
	Port      int    `json:"port"`
	Scheme    string `json:"scheme"`
	ShortCode string `json:"shortCode"`
	Username  string `json:"username"`
	Password  string `json:"password"`
}

type mangoProvider struct {
	mu      sync.Mutex
	via     *upstream
	cache   []mangoServer
	cacheAt time.Time
}

func (p *mangoProvider) Name() string { return "mango" }

func (p *mangoProvider) list(ctx context.Context) ([]mangoServer, error) {
	p.mu.Lock()
	if p.cache != nil && time.Since(p.cacheAt) < 30*time.Minute {
		c := p.cache
		p.mu.Unlock()
		return c, nil
	}
	p.mu.Unlock()
	data, code, err := fetchJSON(ctx, p.via, http.MethodGet, mangoServersURL, http.Header{"Accept": []string{"text/plain"}}, nil)
	if err != nil {
		return nil, err
	}
	if code != http.StatusOK {
		return nil, fmt.Errorf("mango: status %d", code)
	}
	// The gist stores the JSON reversed, base64-encoded and URL-escaped.
	rev := []byte(strings.TrimSpace(string(data)))
	for i, j := 0, len(rev)-1; i < j; i, j = i+1, j-1 {
		rev[i], rev[j] = rev[j], rev[i]
	}
	raw, err := base64.StdEncoding.DecodeString(string(rev))
	if err != nil {
		return nil, fmt.Errorf("mango: decode: %w", err)
	}
	unesc, err := url.PathUnescape(string(raw))
	if err != nil {
		unesc = string(raw)
	}
	var servers []mangoServer
	if err := json.Unmarshal([]byte(unesc), &servers); err != nil || len(servers) == 0 {
		return nil, fmt.Errorf("mango: bad server list: %s", truncate([]byte(unesc), 120))
	}
	p.mu.Lock()
	p.cache, p.cacheAt = servers, time.Now()
	p.mu.Unlock()
	debugLog("mango: %d servers", len(servers))
	return servers, nil
}

func (p *mangoProvider) Regions(ctx context.Context) ([]regionInfo, error) {
	servers, err := p.list(ctx)
	if err != nil {
		return nil, err
	}
	seen := map[string]bool{}
	var out []regionInfo
	for _, s := range servers {
		cc := strings.ToLower(s.ShortCode)
		if cc == "" || seen[cc] {
			continue
		}
		seen[cc] = true
		name := s.Name
		if name == "" {
			name = strings.ToUpper(cc)
		}
		out = append(out, regionInfo{ID: cc, Name: name, Country: strings.ToUpper(cc)})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out, nil
}

func (p *mangoProvider) Servers(ctx context.Context, region string) ([]serverConfig, error) {
	servers, err := p.list(ctx)
	if err != nil {
		return nil, err
	}
	var out []serverConfig
	for _, s := range servers {
		if !strings.EqualFold(s.ShortCode, region) || s.Host == "" || s.Port <= 0 {
			continue
		}
		proto := strings.ToLower(s.Scheme)
		if proto == "" {
			proto = "https"
		}
		u, pw := s.Username, s.Password
		if u == "" {
			u, pw = mangoUser, mangoPass
		}
		out = append(out, serverConfig{Protocol: proto, Port: s.Port, Addr: []string{s.Host}, Username: u, Password: pw, Region: region, Name: s.Name})
		if len(out) == 3 {
			break
		}
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("mango: region %q not found", region)
	}
	return out, nil
}

func (p *mangoProvider) DefaultRegion(ctx context.Context) (regionInfo, error) {
	regs, err := p.Regions(ctx)
	if err != nil {
		return regionInfo{}, err
	}
	for _, r := range regs {
		if r.ID == "nl" {
			return r, nil
		}
	}
	return regs[0], nil
}

// ---- Planet VPN (free pools from config "planet" section + api.freevpnplanet.com, AES-256 payload; auto + HTTPS proxy) ----

// planetPayloadKey is the extension's three VITE_DECRYPT/REVERS/SEARCH keys joined with "+" stripped.
const planetPayloadKey = "C3g4VnKy7riXc/pG5GabbMpwaDh940P82dulCjzx72A="

type planetPool struct {
	ID    int    `json:"id"`
	Key   string `json:"key"`
	Title string `json:"title"`
	CC    string `json:"cc"`
}

type planetProvider struct {
	mu      sync.Mutex
	via     *upstream
	pools   []planetPool
	cache   map[string]serverConfig
	cacheAt map[string]time.Time
}

type planetNode struct {
	Host   string `json:"host"`
	Port   int    `json:"proxy_port"`
	Scheme string `json:"scheme"`
	User   string `json:"access_user"`
	Pass   string `json:"access_key"`
	City   string `json:"city"`
}

func (p *planetProvider) Name() string { return "planet" }

func (p *planetProvider) Regions(_ context.Context) ([]regionInfo, error) {
	out := make([]regionInfo, 0, len(p.pools)+1)
	out = append(out, regionInfo{ID: "auto", Name: "Auto", Country: ""})
	for _, pl := range p.pools {
		out = append(out, regionInfo{ID: pl.Key, Name: pl.Title, Country: strings.ToUpper(pl.CC)})
	}
	return out, nil
}

func (p *planetProvider) autoServer(ctx context.Context) (serverConfig, error) {
	data, code, err := fetchJSON(ctx, p.via, http.MethodGet, "https://cdn.freevpnplanet.com/general/servers-auto.json", http.Header{"Accept": []string{"application/json"}}, nil)
	if err != nil {
		return serverConfig{}, err
	}
	if code != http.StatusOK {
		return serverConfig{}, fmt.Errorf("planet auto: status %d", code)
	}
	var a struct {
		Host  string `json:"host"`
		Port  int    `json:"port"`
		Proto string `json:"proto"`
		User  string `json:"user"`
		Pass  string `json:"pass"`
	}
	if err := json.Unmarshal(data, &a); err != nil || a.Host == "" || a.Port <= 0 {
		return serverConfig{}, fmt.Errorf("planet auto: bad config: %s", truncate(data, 150))
	}
	proto := strings.ToLower(a.Proto)
	if proto == "" {
		proto = "https"
	}
	return serverConfig{Protocol: proto, Port: a.Port, Addr: []string{a.Host}, Username: a.User, Password: a.Pass, Region: "auto", Name: "Auto"}, nil
}

func (p *planetProvider) Servers(ctx context.Context, region string) ([]serverConfig, error) {
	if region == "auto" {
		sc, err := p.autoServer(ctx)
		if err != nil {
			return nil, err
		}
		return []serverConfig{sc}, nil
	}
	pools := p.pools
	var pool *planetPool
	for i := range pools {
		if pools[i].Key == region {
			pool = &pools[i]
			break
		}
	}
	if pool == nil {
		return nil, fmt.Errorf("planet: region %q not found", region)
	}
	p.mu.Lock()
	if p.cache != nil {
		if sc, ok := p.cache[region]; ok && time.Since(p.cacheAt[region]) < 20*time.Minute {
			p.mu.Unlock()
			return []serverConfig{sc}, nil
		}
	}
	p.mu.Unlock()
	data, code, err := fetchJSON(ctx, p.via, http.MethodGet, fmt.Sprintf("https://api.freevpnplanet.com/v2/network/data/extensive?nodes_pool_id=%d&protocol=proxy", pool.ID), http.Header{"Accept": []string{"application/json"}}, nil)
	if err != nil {
		return nil, err
	}
	if code != http.StatusOK {
		return nil, fmt.Errorf("planet: status %d: %s", code, truncate(data, 150))
	}
	var resp struct {
		Payload string `json:"payload"`
	}
	if err := json.Unmarshal(data, &resp); err != nil || resp.Payload == "" {
		return nil, fmt.Errorf("planet: bad response: %s", truncate(data, 150))
	}
	envelopeB64, err := base64.StdEncoding.DecodeString(resp.Payload)
	if err != nil {
		return nil, fmt.Errorf("planet: payload base64: %w", err)
	}
	var env struct {
		IV    string `json:"iv"`
		Value string `json:"value"`
	}
	if err := json.Unmarshal(envelopeB64, &env); err != nil {
		return nil, fmt.Errorf("planet: payload json: %w", err)
	}
	key, err := base64.StdEncoding.DecodeString(planetPayloadKey)
	if err != nil {
		return nil, err
	}
	iv, err := base64.StdEncoding.DecodeString(env.IV)
	if err != nil {
		return nil, err
	}
	ct, err := base64.StdEncoding.DecodeString(env.Value)
	if err != nil {
		return nil, err
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	if len(iv) != aes.BlockSize || len(ct)%aes.BlockSize != 0 {
		return nil, errors.New("planet: bad ciphertext")
	}
	plain := make([]byte, len(ct))
	cipher.NewCBCDecrypter(block, iv).CryptBlocks(plain, ct)
	pad := int(plain[len(plain)-1])
	if pad <= 0 || pad > aes.BlockSize || pad > len(plain) {
		return nil, errors.New("planet: bad padding")
	}
	plain = plain[:len(plain)-pad]
	var dec struct {
		Data planetNode `json:"data"`
	}
	if err := json.Unmarshal(plain, &dec); err != nil || dec.Data.Host == "" {
		return nil, fmt.Errorf("planet: decrypt: %v", err)
	}
	proto := strings.ToLower(dec.Data.Scheme)
	if proto == "" {
		proto = "https"
	}
	sc := serverConfig{Protocol: proto, Port: dec.Data.Port, Addr: []string{dec.Data.Host}, Username: dec.Data.User, Password: dec.Data.Pass, Region: region, Name: pool.Title}
	if dec.Data.Port <= 0 || dec.Data.Host == "" {
		return nil, errors.New("planet: node without host/port")
	}
	p.mu.Lock()
	if p.cache == nil {
		p.cache = map[string]serverConfig{}
		p.cacheAt = map[string]time.Time{}
	}
	p.cache[region], p.cacheAt[region] = sc, time.Now()
	p.mu.Unlock()
	return []serverConfig{sc}, nil
}

func (p *planetProvider) DefaultRegion(ctx context.Context) (regionInfo, error) {
	return regionInfo{ID: "auto", Name: "Auto"}, nil
}

// ---- WorkingVPN (free config from /api/extension/servers; HTTPS edges; hardcoded guest creds) ----

const (
	workingFreeUser = "tsq81t0hnvcltgnrlil3ab5ng"
	workingFreePass = "umXP6JcEFxIqTjJyG3D9f6FdT"
)

type workingNode struct {
	Host     string `json:"host"`
	Protocol string `json:"protocol"`
	Port     int    `json:"port"`
}

type workingServer struct {
	Country      string        `json:"country"`
	CountryCode  string        `json:"country_code"`
	DetailedName string        `json:"detailed_name"`
	Premium      bool          `json:"premium"`
	Enabled      bool          `json:"enabled"`
	Nodes        []workingNode `json:"nodes"`
}

type workingVPNProvider struct {
	mu      sync.Mutex
	via     *upstream
	cache   []workingServer
	cacheAt time.Time
}

func (p *workingVPNProvider) Name() string { return "workingvpn" }

func (p *workingVPNProvider) list(ctx context.Context) ([]workingServer, error) {
	p.mu.Lock()
	if p.cache != nil && time.Since(p.cacheAt) < 20*time.Minute {
		c := p.cache
		p.mu.Unlock()
		return c, nil
	}
	p.mu.Unlock()
	hdr := http.Header{"Accept": []string{"application/json"}, "Origin": []string{"chrome-extension://mhngpdlhojliikfknhfaglpnddniijfh"}}
	data, code, err := fetchJSON(ctx, p.via, http.MethodGet, "https://workingvpn.com/api/extension/servers", hdr, nil)
	if err != nil {
		return nil, err
	}
	if code != http.StatusOK {
		return nil, fmt.Errorf("workingvpn: status %d: %s", code, truncate(data, 150))
	}
	var list []workingServer
	if err := json.Unmarshal(data, &list); err != nil || len(list) == 0 {
		return nil, fmt.Errorf("workingvpn: bad server list: %s", truncate(data, 150))
	}
	p.mu.Lock()
	p.cache, p.cacheAt = list, time.Now()
	p.mu.Unlock()
	debugLog("workingvpn: %d countries (%d free)", len(list), len(workingFree(list)))
	return list, nil
}

func workingFree(list []workingServer) []workingServer {
	out := make([]workingServer, 0, len(list))
	for _, s := range list {
		if !s.Premium && s.Enabled && len(s.Nodes) > 0 {
			out = append(out, s)
		}
	}
	return out
}

func (p *workingVPNProvider) Regions(ctx context.Context) ([]regionInfo, error) {
	list, err := p.list(ctx)
	if err != nil {
		return nil, err
	}
	free := workingFree(list)
	out := make([]regionInfo, 0, len(free))
	for _, s := range free {
		name := s.Country
		if s.DetailedName != "" {
			name = s.Country + " - " + s.DetailedName
		}
		out = append(out, regionInfo{ID: strings.ToLower(s.CountryCode), Name: name, Country: strings.ToUpper(s.CountryCode)})
	}
	return out, nil
}

func (p *workingVPNProvider) Servers(ctx context.Context, region string) ([]serverConfig, error) {
	list, err := p.list(ctx)
	if err != nil {
		return nil, err
	}
	for _, s := range workingFree(list) {
		if !strings.EqualFold(s.CountryCode, region) {
			continue
		}
		out := make([]serverConfig, 0, len(s.Nodes))
		for _, n := range s.Nodes {
			if n.Host == "" || n.Port <= 0 {
				continue
			}
			proto := strings.ToLower(n.Protocol)
			if proto == "" {
				proto = "https"
			}
			out = append(out, serverConfig{Protocol: proto, Port: n.Port, Addr: []string{n.Host}, Username: workingFreeUser, Password: workingFreePass, Region: region, Name: s.Country})
		}
		if len(out) > 0 {
			return out, nil
		}
	}
	return nil, fmt.Errorf("workingvpn: region %q not found", region)
}

func (p *workingVPNProvider) DefaultRegion(ctx context.Context) (regionInfo, error) {
	regs, err := p.Regions(ctx)
	if err != nil {
		return regionInfo{}, err
	}
	if len(regs) == 0 {
		return regionInfo{}, errors.New("workingvpn: no free regions")
	}
	return regs[0], nil
}

// ---- Turbo VPN (live free host list from the webext API; HTTPS proxy; shared app creds) ----

const (
	turboAPIURL     = "https://turbovpn.com/api/mms/serverlist/v1/webext/servers_list"
	turboAPIVersion = "202507111356"
	turboAppUser    = "testuser1"
	turboAppPass    = "e4b72b531a2d10900519"
	turboCacheTTL   = 30 * time.Minute
)

type turboServer struct {
	City string `json:"city"`
	CC   string `json:"cc"`
	Host string `json:"host"`
	IP   string `json:"ip"`
}

type turboServiceConfig struct {
	Ports     []int    `json:"ports"`
	Hostnames []string `json:"hostnames"`
}

type turboAPIServer struct {
	HostIP        string             `json:"host_ip"`
	Country       string             `json:"country"`
	City          string             `json:"city"`
	ServiceConfig turboServiceConfig `json:"service_config"`
}

type turboAPIGroup struct {
	Servers []turboAPIServer `json:"servers"`
}

type turboAPIResponse struct {
	Servers []turboAPIServer `json:"servers"`
	Ext     []turboAPIGroup  `json:"ext"`
}

type turboProvider struct {
	servers []turboServer
	dynamic bool
	apiURL  string
	client  *http.Client
	mu      sync.Mutex
	cache   []turboServer
	cacheAt time.Time
}

func newTurboProvider(fallback []turboServer) *turboProvider {
	return &turboProvider{servers: fallback, dynamic: true}
}

func (p *turboProvider) Name() string { return "turbo" }

var turboCountryNames = map[string]string{
	"SG": "Singapore", "DE": "Germany", "GB": "United Kingdom", "US": "United States",
}

func turboServersFromAPI(resp turboAPIResponse) []turboServer {
	seen := map[string]bool{}
	var out []turboServer
	add := func(list []turboAPIServer) {
		for _, s := range list {
			host := ""
			if len(s.ServiceConfig.Hostnames) > 0 {
				host = strings.TrimSpace(s.ServiceConfig.Hostnames[0])
			}
			if host == "" {
				host = strings.TrimSpace(s.HostIP)
			}
			cc := strings.ToUpper(strings.TrimSpace(s.Country))
			if host == "" || cc == "" {
				continue
			}
			key := cc + "|" + host
			if seen[key] {
				continue
			}
			seen[key] = true
			out = append(out, turboServer{CC: cc, City: s.City, Host: host, IP: s.HostIP})
		}
	}
	add(resp.Servers)
	for _, g := range resp.Ext {
		add(g.Servers)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].CC != out[j].CC {
			return out[i].CC < out[j].CC
		}
		return out[i].Host < out[j].Host
	})
	return out
}

func (p *turboProvider) fetch(ctx context.Context) ([]turboServer, error) {
	apiURL := p.apiURL
	if apiURL == "" {
		apiURL = turboAPIURL
	}
	client := p.client
	if client == nil {
		client = &http.Client{Timeout: 20 * time.Second}
	}
	body := `{"country":"US","user_ip":"1.1.1.1","os_lang":"en-US","login_id":0}`
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, apiURL, strings.NewReader(body))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-App-Type", "302")
	req.Header.Set("X-App-Ver-Code", turboAPIVersion)
	resp, err := client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("turbo serverlist: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		b, _ := io.ReadAll(io.LimitReader(resp.Body, 200))
		return nil, fmt.Errorf("turbo serverlist: status %d: %s", resp.StatusCode, strings.TrimSpace(string(b)))
	}
	var parsed turboAPIResponse
	if err := json.NewDecoder(resp.Body).Decode(&parsed); err != nil {
		return nil, fmt.Errorf("turbo serverlist: %w", err)
	}
	out := turboServersFromAPI(parsed)
	if len(out) == 0 {
		return nil, errors.New("turbo serverlist: no free servers")
	}
	return out, nil
}

func (p *turboProvider) allServers(ctx context.Context) ([]turboServer, error) {
	if !p.dynamic {
		if len(p.servers) == 0 {
			return nil, errors.New(`turbo: no servers configured (add "turbo": [...] to config)`)
		}
		return p.servers, nil
	}
	p.mu.Lock()
	if len(p.cache) > 0 && time.Since(p.cacheAt) < turboCacheTTL {
		cached := append([]turboServer(nil), p.cache...)
		p.mu.Unlock()
		return cached, nil
	}
	p.mu.Unlock()

	servers, err := p.fetch(ctx)
	if err == nil && len(servers) > 0 {
		p.mu.Lock()
		p.cache = append([]turboServer(nil), servers...)
		p.cacheAt = time.Now()
		p.mu.Unlock()
		return servers, nil
	}
	if len(p.servers) > 0 {
		debugLog("turbo: API failed (%v), using config fallback", err)
		return p.servers, nil
	}
	if err == nil {
		err = errors.New("turbo: API returned no servers")
	}
	return nil, err
}

func (p *turboProvider) Regions(ctx context.Context) ([]regionInfo, error) {
	servers, err := p.allServers(ctx)
	if err != nil {
		return nil, err
	}
	seen := map[string]bool{}
	var out []regionInfo
	for _, s := range servers {
		cc := strings.ToUpper(strings.TrimSpace(s.CC))
		if cc == "" || seen[cc] {
			continue
		}
		seen[cc] = true
		name := turboCountryNames[cc]
		if name == "" {
			name = cc
		}
		out = append(out, regionInfo{ID: strings.ToLower(cc), Name: name, Country: cc})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	if len(out) == 0 {
		return nil, errors.New("turbo: no servers available")
	}
	return out, nil
}

func (p *turboProvider) Servers(ctx context.Context, region string) ([]serverConfig, error) {
	cc := strings.ToUpper(strings.TrimSpace(region))
	servers, err := p.allServers(ctx)
	if err != nil {
		return nil, err
	}
	var out []serverConfig
	for _, s := range servers {
		if strings.ToUpper(s.CC) != cc || s.Host == "" {
			continue
		}
		out = append(out, serverConfig{
			Protocol: "https", Port: 443, Addr: []string{s.Host},
			Username: turboAppUser, Password: turboAppPass,
			Region: region, Name: turboCountryNames[cc], Insecure: true,
		})
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("turbo: region %q not found", region)
	}
	return out, nil
}

func (p *turboProvider) DefaultRegion(ctx context.Context) (regionInfo, error) {
	regs, err := p.Regions(ctx)
	if err != nil {
		return regionInfo{}, err
	}
	for _, r := range regs {
		if r.ID == "gb" {
			return r, nil
		}
	}
	return regs[0], nil
}

// ---- ZippaVPN (anonymous session -> Bearer token + proxy credentials; HTTPS proxy) ----

var zippaAPIHosts = []string{"api.zippavpn.com", "api.zippa.tech"}

type zippaProvider struct {
	mu      sync.Mutex
	via     *upstream
	token   string
	user    string
	pass    string
	cache   []zippaCountry
	cacheAt time.Time
}

type zippaServer struct {
	Host string `json:"host"`
	Port int    `json:"port"`
}

type zippaCountry struct {
	Code    string        `json:"code"`
	Name    string        `json:"name"`
	Tier    string        `json:"tier"`
	Load    int           `json:"load"`
	Servers []zippaServer `json:"servers"`
}

func (p *zippaProvider) Name() string { return "zippa" }

func (p *zippaProvider) api(ctx context.Context, method, path string, body any, token string) ([]byte, int, error) {
	hdr := http.Header{"Content-Type": []string{"application/json"}, "Accept": []string{"application/json"}}
	if token != "" {
		hdr.Set("Authorization", "Bearer "+token)
	}
	var raw []byte
	if body != nil {
		var err error
		if raw, err = json.Marshal(body); err != nil {
			return nil, 0, err
		}
	}
	var lastErr error
	for _, h := range zippaAPIHosts {
		data, code, err := fetchJSON(ctx, p.via, method, "https://"+h+"/api/v1"+path, hdr, raw)
		if err != nil {
			lastErr = err
			continue
		}
		return data, code, nil
	}
	return nil, 0, lastErr
}

func (p *zippaProvider) ensureSession(ctx context.Context) (string, string, string, error) {
	p.mu.Lock()
	if p.token != "" {
		t, u, pw := p.token, p.user, p.pass
		p.mu.Unlock()
		return t, u, pw, nil
	}
	p.mu.Unlock()
	dev, _ := randomUDID()
	data, code, err := p.api(ctx, http.MethodPost, "/auth/anonymous", map[string]any{"deviceId": dev}, "")
	if err != nil {
		return "", "", "", err
	}
	if code != http.StatusOK {
		return "", "", "", fmt.Errorf("zippa register: status %d: %s", code, truncate(data, 150))
	}
	var res struct {
		Token           string `json:"token"`
		ProxyCredential struct {
			Username string `json:"username"`
			Password string `json:"password"`
		} `json:"proxyCredential"`
	}
	if err := json.Unmarshal(data, &res); err != nil || res.Token == "" {
		return "", "", "", fmt.Errorf("zippa register: bad response: %s", truncate(data, 150))
	}
	p.mu.Lock()
	p.token, p.user, p.pass = res.Token, res.ProxyCredential.Username, res.ProxyCredential.Password
	p.mu.Unlock()
	debugLog("zippa: anonymous session established")
	return p.token, p.user, p.pass, nil
}

func (p *zippaProvider) list(ctx context.Context) ([]zippaCountry, error) {
	p.mu.Lock()
	if p.cache != nil && time.Since(p.cacheAt) < 20*time.Minute {
		c := p.cache
		p.mu.Unlock()
		return c, nil
	}
	p.mu.Unlock()
	var lastErr error
	for range 2 {
		tok, _, _, err := p.ensureSession(ctx)
		if err != nil {
			return nil, err
		}
		data, code, err := p.api(ctx, http.MethodGet, "/servers", nil, tok)
		if err != nil {
			return nil, err
		}
		if code == http.StatusUnauthorized {
			p.mu.Lock()
			p.token = ""
			p.mu.Unlock()
			lastErr = errors.New("zippa: 401 token expired")
			continue
		}
		if code != http.StatusOK {
			return nil, fmt.Errorf("zippa servers: status %d: %s", code, truncate(data, 150))
		}
		var res struct {
			Countries []zippaCountry `json:"countries"`
		}
		if err := json.Unmarshal(data, &res); err != nil || len(res.Countries) == 0 {
			return nil, fmt.Errorf("zippa servers: bad list: %s", truncate(data, 150))
		}
		p.mu.Lock()
		p.cache, p.cacheAt = res.Countries, time.Now()
		p.mu.Unlock()
		debugLog("zippa: %d countries", len(res.Countries))
		return res.Countries, nil
	}
	return nil, lastErr
}

func (p *zippaProvider) Regions(ctx context.Context) ([]regionInfo, error) {
	cs, err := p.list(ctx)
	if err != nil {
		return nil, err
	}
	out := make([]regionInfo, 0, len(cs))
	for _, c := range cs {
		if len(c.Servers) == 0 {
			continue
		}
		out = append(out, regionInfo{ID: strings.ToLower(c.Code), Name: c.Name, Country: strings.ToUpper(c.Code)})
	}
	return out, nil
}

func (p *zippaProvider) Servers(ctx context.Context, region string) ([]serverConfig, error) {
	cs, err := p.list(ctx)
	if err != nil {
		return nil, err
	}
	_, u, pw, err := p.ensureSession(ctx)
	if err != nil {
		return nil, err
	}
	for _, c := range cs {
		if !strings.EqualFold(c.Code, region) {
			continue
		}
		var out []serverConfig
		for _, s := range c.Servers {
			if s.Host == "" || s.Port <= 0 {
				continue
			}
			out = append(out, serverConfig{Protocol: "https", Port: s.Port, Addr: []string{s.Host}, Username: u, Password: pw, Region: region, Name: c.Name})
		}
		if len(out) > 0 {
			return out, nil
		}
	}
	return nil, fmt.Errorf("zippa: region %q not found", region)
}

func (p *zippaProvider) DefaultRegion(ctx context.Context) (regionInfo, error) {
	regs, err := p.Regions(ctx)
	if err != nil {
		return regionInfo{}, err
	}
	if len(regs) == 0 {
		return regionInfo{}, errors.New("zippa: no regions")
	}
	return regs[0], nil
}

// ---- Touch VPN / Aura (Firebase anonymous -> pango-cloud session -> /user/provide creds; HTTPS proxy) ----

const (
	auraFirebaseKey  = "AIzaSyBAw-hTjkyR5OyqQccPVQHdNAdbJas_Lb0"
	auraLoginURL     = "https://api.pango-cloud.com/user/login"
	auraProvideURL   = "https://api.pango-cloud.com/user/provide"
	auraLocationsURL = "https://api.pango-cloud.com/user/locations"
	auraCarrier      = "touchvpn"
)

type auraLocation struct {
	Name        string `json:"name"`
	Description string `json:"description"`
	Status      string `json:"status"`
	Labels      struct {
		City    string `json:"city"`
		Country string `json:"country"`
	} `json:"labels"`
}

type touchVPNProvider struct {
	mu      sync.Mutex
	via     *upstream
	hash    string
	pango   string
	pangoAt time.Time
	locs    []auraLocation
	locsAt  time.Time
}

func (p *touchVPNProvider) Name() string { return "touchvpn" }

func (p *touchVPNProvider) ensurePango(ctx context.Context) (string, error) {
	p.mu.Lock()
	if p.pango != "" && time.Since(p.pangoAt) < 6*time.Hour {
		t := p.pango
		p.mu.Unlock()
		return t, nil
	}
	if p.hash == "" {
		// extension uses a random per-install 8-char hash embedded in device_id
		b := make([]byte, 4)
		if _, err := cryptorand.Read(b); err == nil {
			p.hash = fmt.Sprintf("abc%x", b)
		} else {
			p.hash = "abc" + fmt.Sprint(time.Now().UnixNano())[:8]
		}
	}
	hash := p.hash
	p.mu.Unlock()

	fbBody := []byte(`{"returnSecureToken":true}`)
	fbData, fbCode, err := fetchJSON(ctx, p.via, http.MethodPost,
		"https://identitytoolkit.googleapis.com/v1/accounts:signUp?key="+auraFirebaseKey,
		http.Header{"Content-Type": []string{"application/json"}}, fbBody)
	if err != nil {
		return "", err
	}
	if fbCode != http.StatusOK {
		return "", fmt.Errorf("touchvpn firebase: status %d: %s", fbCode, truncate(fbData, 150))
	}
	var fb struct {
		IDToken string `json:"idToken"`
	}
	if err := json.Unmarshal(fbData, &fb); err != nil || fb.IDToken == "" {
		return "", fmt.Errorf("touchvpn firebase: bad response: %s", truncate(fbData, 150))
	}

	form := url.Values{
		"access_token": {fb.IDToken},
		"auth_method":  {"firebase"},
		"device_id":    {auraCarrier + "_" + hash},
		"device_type":  {"EXTENSION_CHROME"},
		"carrier_id":   {auraCarrier},
	}
	loginData, loginCode, err := fetchJSON(ctx, p.via, http.MethodPost, auraLoginURL,
		http.Header{"Content-Type": []string{"application/x-www-form-urlencoded"}}, []byte(form.Encode()))
	if err != nil {
		return "", err
	}
	if loginCode != http.StatusOK {
		return "", fmt.Errorf("touchvpn login: status %d: %s", loginCode, truncate(loginData, 150))
	}
	var lj struct {
		Result      string `json:"result"`
		AccessToken string `json:"access_token"`
		Error       string `json:"error"`
	}
	if err := json.Unmarshal(loginData, &lj); err != nil || !strings.EqualFold(lj.Result, "ok") || lj.AccessToken == "" {
		return "", fmt.Errorf("touchvpn login failed: %s", truncate(loginData, 150))
	}
	p.mu.Lock()
	p.pango, p.pangoAt = lj.AccessToken, time.Now()
	p.mu.Unlock()
	debugLog("touchvpn: pango session established")
	return lj.AccessToken, nil
}

func (p *touchVPNProvider) locations(ctx context.Context) ([]auraLocation, error) {
	p.mu.Lock()
	if p.locs != nil && time.Since(p.locsAt) < 30*time.Minute {
		l := p.locs
		p.mu.Unlock()
		return l, nil
	}
	p.mu.Unlock()
	tok, err := p.ensurePango(ctx)
	if err != nil {
		return nil, err
	}
	data, code, err := fetchJSON(ctx, p.via, http.MethodGet, auraLocationsURL+"?access_token="+url.QueryEscape(tok), http.Header{"Accept": []string{"application/json"}}, nil)
	if err != nil {
		return nil, err
	}
	if code != http.StatusOK {
		return nil, fmt.Errorf("touchvpn locations: status %d: %s", code, truncate(data, 150))
	}
	var res struct {
		Result    string         `json:"result"`
		Locations []auraLocation `json:"locations"`
	}
	if err := json.Unmarshal(data, &res); err != nil || len(res.Locations) == 0 {
		return nil, fmt.Errorf("touchvpn locations: bad response: %s", truncate(data, 150))
	}
	p.mu.Lock()
	p.locs, p.locsAt = res.Locations, time.Now()
	p.mu.Unlock()
	return res.Locations, nil
}

func (p *touchVPNProvider) Regions(ctx context.Context) ([]regionInfo, error) {
	locs, err := p.locations(ctx)
	if err != nil {
		return nil, err
	}
	var out []regionInfo
	for _, l := range locs {
		if !strings.EqualFold(l.Status, "OK") {
			continue
		}
		name := l.Description
		if name == "" {
			name = strings.ReplaceAll(l.Name, "-", " ")
		}
		out = append(out, regionInfo{ID: l.Name, Name: name, Country: strings.ToUpper(l.Labels.Country)})
	}
	return out, nil
}

func (p *touchVPNProvider) Servers(ctx context.Context, region string) ([]serverConfig, error) {
	tok, err := p.ensurePango(ctx)
	if err != nil {
		return nil, err
	}
	u := auraProvideURL + "?access_token=" + url.QueryEscape(tok) + "&type=proxy"
	if region != "" && region != "optimal" {
		u += "&location=" + url.QueryEscape(region)
	}
	data, code, err := fetchJSON(ctx, p.via, http.MethodPost, u, http.Header{"Accept": []string{"application/json"}}, nil)
	if err != nil {
		return nil, err
	}
	if code != http.StatusOK {
		return nil, fmt.Errorf("touchvpn provide: status %d: %s", code, truncate(data, 150))
	}
	var res auraProvideResp
	if err := json.Unmarshal(data, &res); err != nil {
		return nil, fmt.Errorf("touchvpn provide: bad response: %s", truncate(data, 150))
	}
	if !strings.EqualFold(res.Result, "OK") {
		return nil, fmt.Errorf("touchvpn provide: %s %s", res.Result, res.Error)
	}
	if res.Username == "" || res.Password == "" || len(res.Servers) == 0 {
		return nil, errors.New("touchvpn provide: empty credentials/servers")
	}
	var expires time.Time
	if res.Expire > 0 {
		expires = time.UnixMilli(res.Expire)
	}
	out := make([]serverConfig, 0, 3)
	for _, s := range res.Servers {
		if s.Address == "" || s.Port <= 0 {
			continue
		}
		out = append(out, serverConfig{
			Protocol: "https", Port: s.Port, Addr: []string{s.Address},
			Username: res.Username, Password: res.Password,
			Region: region, Name: s.Labels.City, Expires: expires,
		})
		if len(out) == 3 {
			break
		}
	}
	if len(out) == 0 {
		return nil, errors.New("touchvpn provide: no usable servers")
	}
	return out, nil
}

type auraProvideResp struct {
	Result   string `json:"result"`
	Error    string `json:"error"`
	Username string `json:"username"`
	Password string `json:"password"`
	Expire   int64  `json:"expire_time"`
	Servers  []struct {
		Address string `json:"address"`
		Port    int    `json:"port"`
		Country string `json:"country"`
		Labels  struct {
			City string `json:"server_city"`
		} `json:"labels"`
	} `json:"servers"`
}

func (p *touchVPNProvider) DefaultRegion(ctx context.Context) (regionInfo, error) {
	return regionInfo{ID: "optimal", Name: "Optimal"}, nil
}
