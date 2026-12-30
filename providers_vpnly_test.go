package main

import (
	"context"
	"os"
	"path/filepath"
	"testing"
)

func TestVPNLYProviderRegionsAndServers(t *testing.T) {
	p := &vpnlyProvider{servers: defaultVpnlyServers}
	regs, err := p.Regions(context.Background())
	if err != nil {
		t.Fatalf("Regions: %v", err)
	}
	if len(regs) != 2 {
		t.Fatalf("regions = %+v, want 2", regs)
	}
	if regs[0].ID != "nl" || regs[1].ID != "us" {
		t.Fatalf("unexpected region order: %+v", regs)
	}
	servers, err := p.Servers(context.Background(), "NL")
	if err != nil {
		t.Fatalf("Servers: %v", err)
	}
	if len(servers) != 1 {
		t.Fatalf("servers = %+v, want 1", servers)
	}
	s := servers[0]
	if s.Protocol != "https" || s.Port != 443 || s.Addr[0] != "nl-hub.freeruproxy.ink" {
		t.Fatalf("unexpected NL server: %+v", s)
	}
	if s.Username != "openproxy" || s.Password == "" {
		t.Fatalf("missing NL credentials: %+v", s)
	}
	if _, err := p.Servers(context.Background(), "jp"); err == nil {
		t.Fatal("expected error for unconfigured region")
	}
	if _, err := (&vpnlyProvider{}).Regions(context.Background()); err == nil {
		t.Fatal("expected error for empty vpnly config")
	}
}

func TestVPNLYTemplateIncludesServers(t *testing.T) {
	dir := t.TempDir()
	path, err := writeConfigTemplate(dir)
	if err != nil {
		t.Fatalf("writeConfigTemplate: %v", err)
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read template: %v", err)
	}
	cfg, _, err := loadConfig(path, filepath.Dir(path))
	if err != nil {
		t.Fatalf("loadConfig: %v", err)
	}
	if len(cfg.Vpnly) != len(defaultVpnlyServers) {
		t.Fatalf("template vpnly count = %d, want %d (%s)", len(cfg.Vpnly), len(defaultVpnlyServers), raw)
	}
}
