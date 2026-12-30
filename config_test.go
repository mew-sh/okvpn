package main

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func readConfigMap(t *testing.T, path string) map[string]any {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var m map[string]any
	if err := json.Unmarshal(b, &m); err != nil {
		t.Fatal(err)
	}
	return m
}

// The static provider lists (formerly embedded JSON files) must come from the
// config file, and a config without them must fail with a clear message rather
// than silently reporting no regions.
func TestConfigProviderData(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "cfg.json")
	raw := `{
  "listen": "127.0.0.1:1",
  "provider": "veepn",
  "region": "optimal",
  "browsec": {"version": 1, "countries": {"nl": {"servers": [{"host": "b.example", "port": 443}]}}},
  "1vpn": {"cities": [{"code": "ams", "city": "Amsterdam", "country": "Netherlands", "cc": "nl", "hosts": ["h.example"]}]},
  "planet": [{"id": 7, "key": "nl_free_pool", "title": "NL Free", "cc": "nl"}],
  "turbo": [{"city": "Singapore", "cc": "SG", "host": "t.example", "ip": "1.2.3.4"}]
}`
	if err := os.WriteFile(path, []byte(raw), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, bootstrap, err := loadConfig(path, dir)
	if err != nil || bootstrap {
		t.Fatalf("loadConfig: bootstrap=%v err=%v", bootstrap, err)
	}

	if cfg.Browsec == nil || cfg.Browsec.Countries["nl"].Servers[0].Host != "b.example" {
		t.Fatalf("browsec section not parsed: %+v", cfg.Browsec)
	}

	ctx := context.Background()
	one := &oneVpnProvider{cities: cfg.oneVpnCities()}
	regs, err := one.Regions(ctx)
	if err != nil || len(regs) != 1 || regs[0].ID != "ams" {
		t.Fatalf("1vpn regions = %v, err=%v", regs, err)
	}
	srvs, err := one.Servers(ctx, "ams")
	if err != nil || len(srvs) != 1 || srvs[0].Addr[0] != "h.example" {
		t.Fatalf("1vpn servers = %+v, err=%v", srvs, err)
	}

	planet := &planetProvider{pools: cfg.Planet}
	regs, err = planet.Regions(ctx)
	if err != nil || len(regs) != 2 || regs[1].ID != "nl_free_pool" {
		t.Fatalf("planet regions = %v, err=%v", regs, err)
	}

	turbo := &turboProvider{servers: cfg.Turbo}
	regs, err = turbo.Regions(ctx)
	if err != nil || len(regs) != 1 || regs[0].ID != "sg" {
		t.Fatalf("turbo regions = %v, err=%v", regs, err)
	}
	srvs, err = turbo.Servers(ctx, "sg")
	if err != nil || len(srvs) != 1 || srvs[0].Addr[0] != "t.example" {
		t.Fatalf("turbo servers = %+v, err=%v", srvs, err)
	}

	// Without the config sections the providers must say what is missing.
	empty := loadConfigData(t, dir, `{"listen":"127.0.0.1:1","provider":"veepn","region":"optimal"}`)
	if _, err := (&oneVpnProvider{cities: empty.oneVpnCities()}).Regions(ctx); err == nil {
		t.Fatal("1vpn without config data: expected error")
	}
	if _, err := (&turboProvider{servers: empty.Turbo}).Regions(ctx); err == nil {
		t.Fatal("turbo without config data: expected error")
	}
	regs, err = (&planetProvider{pools: empty.Planet}).Regions(ctx)
	if err != nil || len(regs) != 1 || regs[0].ID != "auto" {
		t.Fatalf("planet without config data = %v, err=%v (auto pool should remain)", regs, err)
	}
}

func TestConfigFilePathAndBootstrap(t *testing.T) {
	work := t.TempDir()
	exeDir := t.TempDir()
	t.Chdir(work)

	if got, want := configFilePath("", exeDir), filepath.Join(exeDir, defaultConfigName); got != want {
		t.Fatalf("bootstrap path = %q, want %q", got, want)
	}
	if _, bootstrap, err := loadConfig("", exeDir); err != nil || !bootstrap {
		t.Fatalf("missing config: bootstrap=%v err=%v (want true, nil)", bootstrap, err)
	}
	if _, _, err := loadConfig(filepath.Join(exeDir, "nope.json"), exeDir); err == nil {
		t.Fatal("missing explicit config: expected error")
	}

	// exe-dir config is used when ./ has none
	exeCfg := filepath.Join(exeDir, defaultConfigName)
	if err := os.WriteFile(exeCfg, []byte(`{"listen":"127.0.0.1:1","provider":"urban","region":"gb"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if got := configFilePath("", exeDir); got != exeCfg {
		t.Fatalf("exe-dir path = %q, want %q", got, exeCfg)
	}
	cfg, bootstrap, err := loadConfig("", exeDir)
	if err != nil || bootstrap || cfg.Provider != "urban" || cfg.Region != "gb" {
		t.Fatalf("exe-dir load: cfg=%+v bootstrap=%v err=%v", cfg, bootstrap, err)
	}

	// ./config.json wins over the exe dir
	if err := os.WriteFile(defaultConfigName, []byte(`{"provider":"turbo","region":"sg"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if got := configFilePath("", exeDir); got != defaultConfigName {
		t.Fatalf("cwd path = %q, want %q", got, defaultConfigName)
	}
	cfg, bootstrap, err = loadConfig("", exeDir)
	if err != nil || bootstrap || cfg.Provider != "turbo" || cfg.Region != "sg" {
		t.Fatalf("cwd load: cfg=%+v bootstrap=%v err=%v", cfg, bootstrap, err)
	}

	// explicit -config path wins over both
	explicit := filepath.Join(t.TempDir(), "custom.json")
	if err := os.WriteFile(explicit, []byte(`{"provider":"mango","region":"de"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if got := configFilePath(explicit, exeDir); got != explicit {
		t.Fatalf("explicit path = %q, want %q", got, explicit)
	}
	if cfg, _, _ := loadConfig(explicit, exeDir); cfg.Provider != "mango" || cfg.Region != "de" {
		t.Fatalf("explicit load: cfg=%+v", cfg)
	}
}

func TestConfigDNSField(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "cfg.json")
	raw := `{"listen":"127.0.0.1:1","dns":" 1.1.1.1 ","provider":"veepn","region":"optimal"}`
	if err := os.WriteFile(path, []byte(raw), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, bootstrap, err := loadConfig(path, dir)
	if err != nil || bootstrap || cfg.DNS != "1.1.1.1" {
		t.Fatalf("dns load: cfg.DNS=%q bootstrap=%v err=%v", cfg.DNS, bootstrap, err)
	}

	bad := filepath.Join(dir, "bad.json")
	if err := os.WriteFile(bad, []byte(`{"dns":"not-an-ip"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, _, err := loadConfig(bad, dir); err == nil || !strings.Contains(err.Error(), "invalid dns") {
		t.Fatalf("invalid dns config: err=%v", err)
	}

	tplPath, err := writeConfigTemplate(dir)
	if err != nil {
		t.Fatal(err)
	}
	tpl := readConfigMap(t, tplPath)
	if v, ok := tpl["dns"]; !ok || v != "" {
		t.Fatalf("template dns = %v (present=%v), want empty string", v, ok)
	}
}

func TestConfigDefaultsAutoProvider(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "empty.json")
	if err := os.WriteFile(path, []byte(`{}`), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, _, err := loadConfig(path, dir)
	if err != nil || cfg.Provider != autoProvider || cfg.Region != "optimal" {
		t.Fatalf("defaults: provider=%q region=%q err=%v", cfg.Provider, cfg.Region, err)
	}
	tplPath, err := writeConfigTemplate(dir)
	if err != nil {
		t.Fatal(err)
	}
	tpl := readConfigMap(t, tplPath)
	if tpl["provider"] != autoProvider || tpl["region"] != "optimal" {
		t.Fatalf("template provider=%v region=%v, want auto/optimal", tpl["provider"], tpl["region"])
	}
}

func TestUpdateConfigFieldsPreservesOthers(t *testing.T) {
	path := filepath.Join(t.TempDir(), "cfg.json")
	raw := `{
  "listen": "127.0.0.1:10780",
  "provider": "veepn",
  "region": "nl",
  "browsec": {"version": 9007199254740993, "countries": {"nl": {"timezoneOffset": 60}}},
  "1vpn": {"cities": [{"code": "ams"}]}
}`
	if err := os.WriteFile(path, []byte(raw), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := updateConfigFields(path, map[string]any{"provider": "urban", "region": "sg"}); err != nil {
		t.Fatal(err)
	}
	got := readConfigMap(t, path)
	if got["provider"] != "urban" || got["region"] != "sg" {
		t.Fatalf("updated fields = %v/%v", got["provider"], got["region"])
	}
	b, _ := os.ReadFile(path)
	if !strings.Contains(string(b), `"version": 9007199254740993`) {
		t.Fatalf("big number lost precision:\n%s", b)
	}
	if !strings.Contains(string(b), `"1vpn"`) || !strings.Contains(string(b), `"timezoneOffset": 60`) {
		t.Fatalf("other sections lost:\n%s", b)
	}
	if _, err := os.Stat(path + ".tmp"); !os.IsNotExist(err) {
		t.Fatal("temp file left behind")
	}

	// a corrupt config is reported and not overwritten
	if err := os.WriteFile(path, []byte("{broken"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := updateConfigFields(path, map[string]any{"provider": "x"}); err == nil {
		t.Fatal("corrupt config: expected error")
	}
	if b, _ := os.ReadFile(path); string(b) != "{broken" {
		t.Fatalf("corrupt config was overwritten: %q", b)
	}
}

func loadConfigData(t *testing.T, dir, raw string) appConfig {
	t.Helper()
	path := filepath.Join(dir, "empty.json")
	if err := os.WriteFile(path, []byte(raw), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, _, err := loadConfig(path, dir)
	if err != nil {
		t.Fatal(err)
	}
	return cfg
}
