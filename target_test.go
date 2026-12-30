package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestResolveTarget(t *testing.T) {
	cases := []struct {
		name         string
		cfg          appConfig
		providerFlag string
		regionFlag   string
		wantProv     string
		wantRegion   string
		wantErr      string
	}{
		{name: "defaults", cfg: appConfig{Provider: "veepn", Region: "optimal"}, wantProv: "veepn", wantRegion: "optimal"},
		{name: "auto provider", cfg: appConfig{Provider: "auto", Region: "optimal"}, wantProv: "auto", wantRegion: "optimal"},
		{name: "auto spec via flag", cfg: appConfig{Provider: "veepn", Region: "nl"}, providerFlag: "auto", wantProv: "auto", wantRegion: "nl"},
		{name: "provider spec in config", cfg: appConfig{Provider: "urban/us", Region: "optimal"}, wantProv: "urban", wantRegion: "us"},
		{name: "explicit region beats provider spec", cfg: appConfig{Provider: "urban/us", Region: "de"}, wantProv: "urban", wantRegion: "de"},
		{name: "empty region takes spec region", cfg: appConfig{Provider: "urban/us"}, wantProv: "urban", wantRegion: "us"},
		{name: "region spec in config", cfg: appConfig{Provider: "veepn", Region: "urban/gb"}, wantProv: "urban", wantRegion: "gb"},
		{name: "provider flag spec overrides config region", cfg: appConfig{Provider: "veepn", Region: "nl"}, providerFlag: "urban/us", wantProv: "urban", wantRegion: "us"},
		{name: "provider flag plain keeps config region", cfg: appConfig{Provider: "veepn", Region: "nl"}, providerFlag: "urban", wantProv: "urban", wantRegion: "nl"},
		{name: "provider and region flags", cfg: appConfig{Provider: "veepn", Region: "optimal"}, providerFlag: "urban", regionFlag: "gb", wantProv: "urban", wantRegion: "gb"},
		{name: "region flag spec overrides provider flag", cfg: appConfig{Provider: "veepn", Region: "optimal"}, providerFlag: "veepn", regionFlag: "urban/us", wantProv: "urban", wantRegion: "us"},
		{name: "region list with config spec", cfg: appConfig{Provider: "urban/us", Region: "optimal"}, regionFlag: "list", wantProv: "urban", wantRegion: "list"},
		{name: "list via combined spec", cfg: appConfig{Provider: "veepn", Region: "optimal"}, regionFlag: "urban/list", wantProv: "urban", wantRegion: "list"},
		{name: "whitespace trimmed", cfg: appConfig{Provider: " urban / us "}, wantProv: "urban", wantRegion: "us"},
		{name: "empty region after slash defaults to optimal", cfg: appConfig{Provider: "urban/"}, wantProv: "urban", wantRegion: "optimal"},
		{name: "unknown provider in spec", cfg: appConfig{Provider: "nope/us"}, wantErr: "unknown provider"},
		{name: "missing provider part", cfg: appConfig{Provider: "/us"}, wantErr: "empty provider"},
		{name: "empty everything", cfg: appConfig{}, wantErr: "empty provider"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			prov, reg, err := resolveTarget(tc.cfg, tc.providerFlag, tc.regionFlag)
			if tc.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
					t.Fatalf("err = %v, want contains %q", err, tc.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected err: %v", err)
			}
			if prov != tc.wantProv || reg != tc.wantRegion {
				t.Fatalf("got %s/%s, want %s/%s", prov, reg, tc.wantProv, tc.wantRegion)
			}
		})
	}
}

func TestConfigCombinedTarget(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "cfg.json")
	raw := `{"listen":"127.0.0.1:1","provider":"urban/us","region":"optimal"}`
	if err := os.WriteFile(path, []byte(raw), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, _, err := loadConfig(path, dir)
	if err != nil {
		t.Fatal(err)
	}
	prov, reg, err := resolveTarget(cfg, "", "")
	if err != nil || prov != "urban" || reg != "us" {
		t.Fatalf("got %s/%s err=%v, want urban/us", prov, reg, err)
	}
}
