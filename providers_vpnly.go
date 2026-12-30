package main

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"strings"
)

// ---- VPNLY (free HTTPS proxy hubs from config "vpnly" section; extension v3.0.0) ----

type vpnlyServer struct {
	City  string `json:"city"`
	CC    string `json:"cc"`
	Host  string `json:"host"`
	Port  int    `json:"port"`
	Proto string `json:"proto"`
	User  string `json:"user"`
	Pass  string `json:"pass"`
}

type vpnlyProvider struct {
	servers []vpnlyServer
}

func (p *vpnlyProvider) Name() string { return "vpnly" }

var vpnlyCountryNames = map[string]string{
	"DE": "Germany", "US": "United States", "FR": "France", "NL": "Netherlands",
}

func (p *vpnlyProvider) Regions(_ context.Context) ([]regionInfo, error) {
	seen := map[string]bool{}
	var out []regionInfo
	for _, s := range p.servers {
		cc := strings.ToUpper(strings.TrimSpace(s.CC))
		if s.Host == "" || cc == "" || seen[cc] {
			continue
		}
		seen[cc] = true
		name := vpnlyCountryNames[cc]
		if name == "" {
			name = cc
		}
		out = append(out, regionInfo{ID: strings.ToLower(cc), Name: name, Country: cc})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	if len(out) == 0 {
		return nil, errors.New(`vpnly: no servers configured (add "vpnly": [...] to config)`)
	}
	return out, nil
}

func (p *vpnlyProvider) Servers(_ context.Context, region string) ([]serverConfig, error) {
	cc := strings.ToUpper(strings.TrimSpace(region))
	var out []serverConfig
	for _, s := range p.servers {
		if strings.ToUpper(s.CC) != cc || s.Host == "" {
			continue
		}
		proto := strings.ToLower(s.Proto)
		if proto == "" {
			proto = "https"
		}
		port := s.Port
		if port <= 0 {
			port = 443
		}
		name := s.City
		if name == "" {
			name = vpnlyCountryNames[cc]
		}
		out = append(out, serverConfig{
			Protocol: proto, Port: port, Addr: []string{s.Host},
			Username: s.User, Password: s.Pass, Region: strings.ToLower(cc), Name: name,
		})
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("vpnly: region %q not found", region)
	}
	return out, nil
}

func (p *vpnlyProvider) DefaultRegion(ctx context.Context) (regionInfo, error) {
	regs, err := p.Regions(ctx)
	if err != nil {
		return regionInfo{}, err
	}
	return regs[0], nil
}
