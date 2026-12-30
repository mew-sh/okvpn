package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"
)

// ---- UVPN (extension v8.0.11: fake user -> /v2/servers/ping -> /v2/servers/pac; HTTPS proxy) ----

const uvpnBaseURL = "https://api.uvpn.me"

type uvpnLocation struct {
	IP             string `json:"ip"`
	CountryCode    string `json:"country_code"`
	CountryName    string `json:"country_name"`
	Region         string `json:"region"`
	OriginalRegion string `json:"original_region"`
	Mode           string `json:"mode"`
	Load           int    `json:"load"`
	Lock           bool   `json:"lock"`
}

type uvpnProvider struct {
	mu      sync.Mutex
	via     *upstream
	baseURL string
	id      int64
	device  string
	auth    string
	locs    []uvpnLocation
	locsAt  time.Time
}

func (p *uvpnProvider) Name() string { return "uvpn" }

func (p *uvpnProvider) base() string {
	if p.baseURL != "" {
		return p.baseURL
	}
	return uvpnBaseURL
}

func (p *uvpnProvider) ensureSession(ctx context.Context) error {
	p.mu.Lock()
	if p.auth != "" && p.device != "" {
		p.mu.Unlock()
		return nil
	}
	p.mu.Unlock()

	body := map[string]any{
		"version": "8.0.11", "platform": "Windows", "browser": "Chrome",
		"browser_lang": "en-US", "type": "browser-extension", "user_version": "UVPNv3",
		"ad_campaign_tag": "1000_store", "ad_campaign_subid": "",
	}
	raw, _ := json.Marshal(body)
	data, code, err := fetchJSON(ctx, p.via, http.MethodPost, p.base()+"/v2/user/create",
		http.Header{"Content-Type": []string{"application/json"}, "Accept": []string{"application/json"}}, raw)
	if err != nil {
		return err
	}
	if code != http.StatusOK {
		return fmt.Errorf("uvpn create: status %d: %s", code, truncate(data, 150))
	}
	var res struct {
		Type string `json:"type"`
		Data struct {
			ID          int64  `json:"id"`
			DeviceToken string `json:"device_token"`
			AuthToken   string `json:"auth_token"`
		} `json:"data"`
		Msg string `json:"msg"`
	}
	if err := json.Unmarshal(data, &res); err != nil || res.Type != "success" || res.Data.AuthToken == "" || res.Data.DeviceToken == "" {
		return fmt.Errorf("uvpn create: bad response: %s", truncate(data, 150))
	}
	p.mu.Lock()
	p.id, p.device, p.auth = res.Data.ID, res.Data.DeviceToken, res.Data.AuthToken
	p.mu.Unlock()
	debugLog("uvpn: session created (id=%d)", res.Data.ID)
	return nil
}

func (p *uvpnProvider) locations(ctx context.Context) ([]uvpnLocation, error) {
	p.mu.Lock()
	if p.locs != nil && time.Since(p.locsAt) < 30*time.Minute {
		l := p.locs
		p.mu.Unlock()
		return l, nil
	}
	p.mu.Unlock()
	if err := p.ensureSession(ctx); err != nil {
		return nil, err
	}
	p.mu.Lock()
	auth, dev := p.auth, p.device
	p.mu.Unlock()
	body, _ := json.Marshal(map[string]string{"device_token": dev})
	data, code, err := fetchJSON(ctx, p.via, http.MethodPost, p.base()+"/v2/servers/ping",
		http.Header{"Content-Type": []string{"application/json"}, "Accept": []string{"application/json"}, "Authorization": []string{auth}}, body)
	if err != nil {
		return nil, err
	}
	if code == http.StatusUnauthorized {
		p.mu.Lock()
		p.auth, p.device = "", ""
		p.mu.Unlock()
		return nil, errors.New("uvpn servers: unauthorized (session expired)")
	}
	if code != http.StatusOK {
		return nil, fmt.Errorf("uvpn servers: status %d: %s", code, truncate(data, 150))
	}
	var res struct {
		Locations []uvpnLocation `json:"locations"`
	}
	if err := json.Unmarshal(data, &res); err != nil || len(res.Locations) == 0 {
		return nil, fmt.Errorf("uvpn servers: bad response: %s", truncate(data, 150))
	}
	p.mu.Lock()
	p.locs, p.locsAt = res.Locations, time.Now()
	p.mu.Unlock()
	return res.Locations, nil
}

func (p *uvpnProvider) Regions(ctx context.Context) ([]regionInfo, error) {
	locs, err := p.locations(ctx)
	if err != nil {
		return nil, err
	}
	seen := map[string]bool{}
	var out []regionInfo
	for _, l := range locs {
		if l.Mode != "common" || l.Lock || l.Region == "" || seen[l.Region] {
			continue
		}
		seen[l.Region] = true
		name := l.CountryName
		if l.OriginalRegion != "" && l.OriginalRegion != l.CountryName {
			name += " - " + l.OriginalRegion
		}
		out = append(out, regionInfo{ID: l.Region, Name: name, Country: strings.ToUpper(l.CountryCode)})
	}
	if len(out) == 0 {
		return nil, errors.New("uvpn: no free locations")
	}
	return out, nil
}

func (p *uvpnProvider) Servers(ctx context.Context, region string) ([]serverConfig, error) {
	locs, err := p.locations(ctx)
	if err != nil {
		return nil, err
	}
	var loc *uvpnLocation
	for i := range locs {
		if locs[i].Mode != "common" || locs[i].Lock {
			continue
		}
		if locs[i].Region == region || strings.EqualFold(locs[i].Region, region) {
			loc = &locs[i]
			break
		}
	}
	if loc == nil {
		return nil, fmt.Errorf("uvpn: region %q not found", region)
	}
	p.mu.Lock()
	auth, dev, id := p.auth, p.device, p.id
	p.mu.Unlock()
	body, _ := json.Marshal(map[string]string{"device_token": dev, "country": loc.Region})
	data, code, err := fetchJSON(ctx, p.via, http.MethodPost, p.base()+"/v2/servers/pac",
		http.Header{"Content-Type": []string{"application/json"}, "Accept": []string{"application/json"}, "Authorization": []string{auth}}, body)
	if err != nil {
		return nil, err
	}
	if code != http.StatusOK {
		return nil, fmt.Errorf("uvpn pac: status %d: %s", code, truncate(data, 150))
	}
	var res struct {
		Type string `json:"type"`
		Msg  string `json:"msg"`
		Data struct {
			Server struct {
				IP               string `json:"ip"`
				Path             string `json:"path"`
				Port             string `json:"port"`
				Schema           string `json:"schema"`
				RemoteIdentifier string `json:"remote_identifier"`
			} `json:"server"`
			ServerToken string `json:"server_token"`
		} `json:"data"`
	}
	if err := json.Unmarshal(data, &res); err != nil || res.Type != "success" || res.Data.ServerToken == "" {
		return nil, fmt.Errorf("uvpn pac: bad response: %s", truncate(data, 150))
	}
	host := res.Data.Server.Path
	if host == "" {
		host = res.Data.Server.RemoteIdentifier
	}
	if host == "" {
		host = res.Data.Server.IP
	}
	if host == "" {
		return nil, errors.New("uvpn pac: empty server host")
	}
	port, _ := strconv.Atoi(res.Data.Server.Port)
	if port <= 0 {
		port = 443
	}
	proto := strings.ToLower(res.Data.Server.Schema)
	if proto == "" || proto == "schema" {
		proto = "https"
	}
	username := fmt.Sprintf("%s&%d", dev, id)
	return []serverConfig{{
		Protocol: proto, Port: port, Addr: []string{host},
		Username: username, Password: res.Data.ServerToken,
		Region: loc.Region, Name: loc.CountryName,
	}}, nil
}

func (p *uvpnProvider) DefaultRegion(ctx context.Context) (regionInfo, error) {
	regs, err := p.Regions(ctx)
	if err != nil {
		return regionInfo{}, err
	}
	return regs[0], nil
}
