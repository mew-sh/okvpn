package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	tea "github.com/charmbracelet/bubbletea"
)

type fakeProvider struct {
	name    string
	regions []regionInfo
	servers map[string][]serverConfig
	regErr  error
	srvErr  error
}

func (f *fakeProvider) Name() string { return f.name }

func (f *fakeProvider) Regions(context.Context) ([]regionInfo, error) {
	if f.regErr != nil {
		return nil, f.regErr
	}
	return f.regions, nil
}

func (f *fakeProvider) DefaultRegion(context.Context) (regionInfo, error) {
	if f.regErr != nil {
		return regionInfo{}, f.regErr
	}
	if len(f.regions) == 0 {
		return regionInfo{}, errors.New("no regions")
	}
	return f.regions[0], nil
}

func (f *fakeProvider) Servers(_ context.Context, region string) ([]serverConfig, error) {
	if f.srvErr != nil {
		return nil, f.srvErr
	}
	sc := f.servers[region]
	if len(sc) == 0 {
		return nil, fmt.Errorf("region %q not found", region)
	}
	return sc, nil
}

func fakeServers(regions ...string) map[string][]serverConfig {
	out := make(map[string][]serverConfig, len(regions))
	for _, r := range regions {
		out[r] = []serverConfig{{Protocol: "http", Addr: []string{"127.0.0.1"}, Port: 1, Region: r}}
	}
	return out
}

func newTestTUI(t *testing.T) (model, *tuiState, *fakeProvider, *fakeProvider) {
	t.Helper()
	veepn := &fakeProvider{
		name: "veepn",
		regions: []regionInfo{
			{ID: "nl", Name: "Amsterdam", Country: "NL"},
			{ID: "sg", Name: "Singapore", Country: "SG"},
		},
		servers: fakeServers("nl", "sg"),
	}
	urban := &fakeProvider{
		name: "urban",
		regions: []regionInfo{
			{ID: "us", Name: "United States", Country: "US"},
			{ID: "gb", Name: "United Kingdom", Country: "GB"},
			{ID: "de", Name: "Germany", Country: "DE"},
		},
		servers: fakeServers("us", "gb", "de"),
	}
	up := &upstream{}
	up.swap(veepn.servers["nl"])
	st := &tuiState{
		up: up, listen: "127.0.0.1:10780", provider: "veepn", region: "nl",
		providers: map[string]provider{"veepn": veepn, "urban": urban},
		order:     []string{"veepn", "urban"},
	}
	m := model{ctx: context.Background(), st: st}
	return m, st, veepn, urban
}

func sendKey(m model, msg tea.KeyMsg) (model, tea.Cmd) {
	mm, cmd := m.Update(msg)
	return mm.(model), cmd
}

func typeText(m model, s string) (model, tea.Cmd) {
	return sendKey(m, tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune(s)})
}

func pressKey(m model, k tea.KeyType) (model, tea.Cmd) {
	return sendKey(m, tea.KeyMsg{Type: k})
}

func deliver(m model, cmd tea.Cmd) model {
	if cmd == nil {
		return m
	}
	mm, _ := m.Update(cmd())
	return mm.(model)
}

func upRegions(u *upstream) []string {
	u.mu.Lock()
	defer u.mu.Unlock()
	out := make([]string, 0, len(u.servers))
	for _, s := range u.servers {
		out = append(out, s.Region)
	}
	return out
}

// pickProviderAndRegion drives [1] -> provider -> regions -> region.
func pickProviderAndRegion(t *testing.T, m model, providerName, regionID string) model {
	t.Helper()
	idx := -1
	for i, n := range m.providers {
		if n == providerName {
			idx = i
		}
	}
	if idx < 0 {
		t.Fatalf("provider %q not in picker %v", providerName, m.providers)
	}
	for m.choice < idx {
		m, _ = pressKey(m, tea.KeyDown)
	}
	for m.choice > idx {
		m, _ = pressKey(m, tea.KeyUp)
	}
	var cmd tea.Cmd
	m, cmd = pressKey(m, tea.KeyEnter)
	if cmd == nil {
		t.Fatal("enter on provider returned no command")
	}
	if !m.busy {
		t.Fatal("loading regions must set busy")
	}
	m = deliver(m, cmd)
	if m.mode != modeRegion {
		t.Fatalf("mode = %v, want region picker (err=%q)", m.mode, m.err)
	}
	if regionID == "optimal" {
		for m.choice > 0 {
			m, _ = pressKey(m, tea.KeyUp)
		}
	} else {
		m, _ = typeText(m, regionID)
		list := m.filteredRegions()
		want := -1
		for i, r := range list {
			if r.ID == regionID {
				want = i + 1
			}
		}
		if want < 0 {
			t.Fatalf("region %q not matched by filter %q: %v", regionID, regionID, list)
		}
		for m.choice < want {
			m, _ = pressKey(m, tea.KeyDown)
		}
	}
	m, cmd = pressKey(m, tea.KeyEnter)
	if cmd == nil {
		t.Fatal("enter on region returned no command")
	}
	return deliver(m, cmd)
}

func TestTUIProviderPickerAndRegionSwitch(t *testing.T) {
	m, st, _, _ := newTestTUI(t)
	m, _ = typeText(m, "1")
	if m.mode != modeProvider || m.choice != 0 || len(m.providers) != 2 {
		t.Fatalf("picker state: mode=%v choice=%d providers=%v", m.mode, m.choice, m.providers)
	}
	m = pickProviderAndRegion(t, m, "urban", "gb")
	if m.mode != modeMain || m.busy || m.err != "" {
		t.Fatalf("after switch: mode=%v busy=%v err=%q", m.mode, m.busy, m.err)
	}
	if got := st.activeTarget(); got != (targetInfo{"urban", "gb"}) {
		t.Fatalf("target = %+v, want urban/gb", got)
	}
	if regs := upRegions(st.up); len(regs) != 1 || regs[0] != "gb" {
		t.Fatalf("upstream regions = %v, want [gb]", regs)
	}
	st.up.mu.Lock()
	ref := st.up.refresher
	st.up.mu.Unlock()
	if ref == nil {
		t.Fatal("refresher not rewired after switch")
	}
	srvs, err := ref(context.Background())
	if err != nil || len(srvs) != 1 || srvs[0].Region != "gb" {
		t.Fatalf("refresher = %v, err=%v, want gb server", srvs, err)
	}
}

func TestTUIProviderPickerPreselectsActive(t *testing.T) {
	m, st, _, _ := newTestTUI(t)
	st.mu.Lock()
	st.provider, st.region = "urban", "us"
	st.mu.Unlock()
	m, _ = typeText(m, "1")
	if m.mode != modeProvider || m.choice != 1 {
		t.Fatalf("choice = %d, want 1 (urban); mode=%v", m.choice, m.mode)
	}
	view := m.View()
	if !strings.Contains(view, "urban") || !strings.Contains(view, "(active)") {
		t.Fatalf("view missing active marker:\n%s", view)
	}
	m, _ = pressKey(m, tea.KeyEsc)
	if m.mode != modeMain {
		t.Fatalf("esc: mode = %v, want main", m.mode)
	}
}

func TestTUIProviderRegionsError(t *testing.T) {
	m, st, _, urban := newTestTUI(t)
	urban.regErr = errors.New("blocked")
	m, _ = typeText(m, "1")
	m, _ = pressKey(m, tea.KeyDown)
	var cmd tea.Cmd
	m, cmd = pressKey(m, tea.KeyEnter)
	m = deliver(m, cmd)
	if m.mode != modeMain || m.busy {
		t.Fatalf("mode=%v busy=%v, want main/not busy", m.mode, m.busy)
	}
	if !strings.Contains(m.err, "regions for urban") || !strings.Contains(m.err, "blocked") {
		t.Fatalf("err = %q, want regions error", m.err)
	}
	if got := st.activeTarget(); got != (targetInfo{"veepn", "nl"}) {
		t.Fatalf("target changed to %+v after failed load", got)
	}
}

func TestTUIQuickSwitch(t *testing.T) {
	m, st, _, _ := newTestTUI(t)

	m, _ = typeText(m, "4")
	if m.mode != modeQuick {
		t.Fatalf("mode = %v, want quick", m.mode)
	}
	m, _ = typeText(m, "urban/us")
	var cmd tea.Cmd
	m, cmd = pressKey(m, tea.KeyEnter)
	if cmd == nil || !m.busy {
		t.Fatalf("quick switch: cmd=%v busy=%v", cmd != nil, m.busy)
	}
	m = deliver(m, cmd)
	if m.err != "" || m.busy || m.mode != modeMain {
		t.Fatalf("after quick switch: err=%q busy=%v mode=%v", m.err, m.busy, m.mode)
	}
	if got := st.activeTarget(); got != (targetInfo{"urban", "us"}) {
		t.Fatalf("target = %+v, want urban/us", got)
	}
	if regs := upRegions(st.up); len(regs) != 1 || regs[0] != "us" {
		t.Fatalf("upstream regions = %v", regs)
	}

	// bare provider uses its default ("optimal") region
	m, _ = typeText(m, "4")
	m, _ = typeText(m, "veepn")
	m, cmd = pressKey(m, tea.KeyEnter)
	m = deliver(m, cmd)
	if m.err != "" {
		t.Fatalf("switch: %v", m.err)
	}
	if got := st.activeTarget(); got != (targetInfo{"veepn", "nl"}) {
		t.Fatalf("target = %+v, want veepn/nl", got)
	}
}

func TestTUIQuickSwitchErrors(t *testing.T) {
	m, st, _, _ := newTestTUI(t)
	m, _ = typeText(m, "4")
	m, _ = typeText(m, "nope/us")
	m, cmd := pressKey(m, tea.KeyEnter)
	if cmd != nil {
		t.Fatal("unknown provider must not start a switch")
	}
	if !strings.Contains(m.err, "unknown provider") {
		t.Fatalf("err = %q, want unknown provider", m.err)
	}
	if m.mode != modeQuick {
		t.Fatalf("mode = %v, want quick (input stays editable)", m.mode)
	}
	if got := st.activeTarget(); got != (targetInfo{"veepn", "nl"}) {
		t.Fatalf("target changed to %+v", got)
	}

	m, _ = pressKey(m, tea.KeyCtrlU)
	m, _ = typeText(m, "/us")
	m, cmd = pressKey(m, tea.KeyEnter)
	if cmd != nil || !strings.Contains(m.err, "invalid target") {
		t.Fatalf("cmd=%v err=%q, want invalid target", cmd != nil, m.err)
	}
}

func TestTUIQuickSwitchEditing(t *testing.T) {
	m, st, _, _ := newTestTUI(t)
	m, _ = typeText(m, "4")
	m, _ = typeText(m, "abx")
	m, _ = pressKey(m, tea.KeyBackspace)
	if m.input != "ab" {
		t.Fatalf("after backspace input = %q, want ab", m.input)
	}
	m, _ = pressKey(m, tea.KeyCtrlU)
	if m.input != "" {
		t.Fatalf("after ctrl+u input = %q, want empty", m.input)
	}
	m, _ = typeText(m, "urban/gb")
	m, cmd := pressKey(m, tea.KeyEnter)
	m = deliver(m, cmd)
	if m.err != "" {
		t.Fatalf("switch: %v", m.err)
	}
	if got := st.activeTarget(); got != (targetInfo{"urban", "gb"}) {
		t.Fatalf("target = %+v, want urban/gb", got)
	}
}

func TestTUISwitchPersistsTarget(t *testing.T) {
	m, st, _, urban := newTestTUI(t)
	cfgPath := filepath.Join(t.TempDir(), "okvpn.json")
	raw := `{
  "listen": "127.0.0.1:10780",
  "provider": "veepn",
  "region": "nl",
  "dns": "8.8.8.8",
  "token": "",
  "custom": {"keep": true}
}`
	if err := os.WriteFile(cfgPath, []byte(raw), 0o600); err != nil {
		t.Fatal(err)
	}
	st.cfgPath = cfgPath

	// [1] -> provider picker (veepn preselected) -> urban -> filter "gb" -> enter
	m, _ = typeText(m, "1")
	m, _ = pressKey(m, tea.KeyDown)
	var cmd tea.Cmd
	m, cmd = pressKey(m, tea.KeyEnter)
	m = deliver(m, cmd)
	if m.mode != modeRegion {
		t.Fatalf("mode = %v (err=%q)", m.mode, m.err)
	}
	m, _ = typeText(m, "gb")
	m, cmd = pressKey(m, tea.KeyEnter)
	m = deliver(m, cmd)
	if m.err != "" {
		t.Fatalf("switch: %v", m.err)
	}
	got := readConfigMap(t, cfgPath)
	if got["provider"] != "urban" || got["region"] != "gb" {
		t.Fatalf("saved target = %v/%v, want urban/gb", got["provider"], got["region"])
	}
	if _, ok := got["custom"]; !ok {
		t.Fatalf("unknown config field dropped: %v", got)
	}
	if got["dns"] != "8.8.8.8" {
		t.Fatalf("target switch changed saved dns = %v", got["dns"])
	}

	// a failed switch must leave the saved target untouched
	urban.srvErr = errors.New("boom")
	m, _ = typeText(m, "4")
	m, _ = typeText(m, "urban/de")
	m, cmd = pressKey(m, tea.KeyEnter)
	m = deliver(m, cmd)
	if m.err == "" {
		t.Fatal("expected switch error")
	}
	got = readConfigMap(t, cfgPath)
	if got["provider"] != "urban" || got["region"] != "gb" {
		t.Fatalf("failed switch changed saved target: %v/%v", got["provider"], got["region"])
	}
}

func TestTUISwitchErrorKeepsOldTarget(t *testing.T) {
	m, st, _, urban := newTestTUI(t)
	urban.srvErr = errors.New("denied")
	m, _ = typeText(m, "4")
	m, _ = typeText(m, "urban/us")
	m, cmd := pressKey(m, tea.KeyEnter)
	m = deliver(m, cmd)
	if m.busy || m.mode != modeMain {
		t.Fatalf("busy=%v mode=%v", m.busy, m.mode)
	}
	if !strings.Contains(m.err, "denied") {
		t.Fatalf("err = %q, want denied", m.err)
	}
	if got := st.activeTarget(); got != (targetInfo{"veepn", "nl"}) {
		t.Fatalf("target = %+v, want old veepn/nl", got)
	}
	if regs := upRegions(st.up); len(regs) != 1 || regs[0] != "nl" {
		t.Fatalf("upstream regions = %v, want old [nl]", regs)
	}
}

func TestApplyTargetOptimalAndUnknown(t *testing.T) {
	_, st, _, _ := newTestTUI(t)
	if err := st.applyTarget(context.Background(), "nope", "us"); err == nil || !strings.Contains(err.Error(), "unknown provider") {
		t.Fatalf("unknown provider err = %v", err)
	}
	if err := st.applyTarget(context.Background(), "urban", "optimal"); err != nil {
		t.Fatalf("optimal: %v", err)
	}
	if got := st.activeTarget(); got != (targetInfo{"urban", "us"}) {
		t.Fatalf("optimal resolved to %+v, want urban/us", got)
	}
	if err := st.applyTarget(context.Background(), "urban", ""); err != nil {
		t.Fatalf("empty region: %v", err)
	}
	if got := st.activeTarget(); got != (targetInfo{"urban", "us"}) {
		t.Fatalf("empty region resolved to %+v, want urban/us", got)
	}
}

func TestTUIRegionFilterAndScroll(t *testing.T) {
	m, st, _, _ := newTestTUI(t)
	many := &fakeProvider{name: "many", servers: make(map[string][]serverConfig)}
	for i := range 40 {
		id := fmt.Sprintf("r%02d", i)
		many.regions = append(many.regions, regionInfo{ID: id, Name: fmt.Sprintf("Region %02d", i), Country: "XX"})
		many.servers[id] = []serverConfig{{Protocol: "http", Addr: []string{"127.0.0.1"}, Port: 1, Region: id}}
	}
	st.providers["many"] = many
	st.order = append(st.order, "many")

	m, _ = typeText(m, "1")
	for m.choice < 2 {
		m, _ = pressKey(m, tea.KeyDown)
	}
	var cmd tea.Cmd
	m, cmd = pressKey(m, tea.KeyEnter)
	m = deliver(m, cmd)
	if m.mode != modeRegion || m.pending != "many" {
		t.Fatalf("mode=%v pending=%q", m.mode, m.pending)
	}

	view := m.View()
	if !strings.Contains(view, "optimal") || !strings.Contains(view, "r00") || strings.Contains(view, "r39") {
		t.Fatalf("initial window wrong:\n%s", view)
	}
	if !strings.Contains(view, "↓ 31 more") {
		t.Fatalf("missing more indicator:\n%s", view)
	}

	for range 15 {
		m, _ = pressKey(m, tea.KeyDown)
	}
	view = m.View()
	if !strings.Contains(view, "r14") || strings.Contains(view, "r00") || !strings.Contains(view, "↑ 10 more") {
		t.Fatalf("scrolled window wrong:\n%s", view)
	}

	for range 100 {
		m, _ = pressKey(m, tea.KeyDown)
	}
	if m.choice != 40 {
		t.Fatalf("choice = %d, want 40", m.choice)
	}
	view = m.View()
	if !strings.Contains(view, "r39") || !strings.Contains(view, "r30") || strings.Count(view, " more") != 1 {
		t.Fatalf("end window wrong:\n%s", view)
	}

	// typing filters the list and moves the cursor to the first match
	m, _ = typeText(m, "r1")
	if m.filter != "r1" || m.choice != 1 {
		t.Fatalf("filter=%q choice=%d", m.filter, m.choice)
	}
	if got := len(m.filteredRegions()); got != 10 {
		t.Fatalf("filter r1 matched %d, want 10", got)
	}
	view = m.View()
	if !strings.Contains(view, "10/40 matches") {
		t.Fatalf("filter line missing:\n%s", view)
	}
	m, _ = pressKey(m, tea.KeyBackspace)
	if m.filter != "r" || m.choice != 1 || len(m.filteredRegions()) != 40 {
		t.Fatalf("after backspace filter=%q choice=%d matches=%d", m.filter, m.choice, len(m.filteredRegions()))
	}
	m, _ = pressKey(m, tea.KeyCtrlU)
	if m.filter != "" || m.choice != 0 {
		t.Fatalf("after ctrl+u filter=%q choice=%d", m.filter, m.choice)
	}

	// esc backs out: region picker -> provider picker -> main
	m, _ = pressKey(m, tea.KeyEsc)
	if m.mode != modeProvider {
		t.Fatalf("esc from regions: mode = %v, want provider", m.mode)
	}
	m, _ = pressKey(m, tea.KeyEsc)
	if m.mode != modeMain {
		t.Fatalf("esc from providers: mode = %v, want main", m.mode)
	}
}

func TestTUIRegionFilterEnterPicksFirstMatch(t *testing.T) {
	m, st, _, _ := newTestTUI(t)
	m, _ = typeText(m, "1")
	var cmd tea.Cmd
	m, cmd = pressKey(m, tea.KeyEnter) // provider veepn is preselected
	m = deliver(m, cmd)
	if m.mode != modeRegion {
		t.Fatalf("mode = %v (err=%q)", m.mode, m.err)
	}
	m, _ = typeText(m, "sg")
	if m.choice != 1 {
		t.Fatalf("choice after filter = %d, want 1", m.choice)
	}
	m, cmd = pressKey(m, tea.KeyEnter)
	m = deliver(m, cmd)
	if m.err != "" {
		t.Fatalf("switch: %v", m.err)
	}
	if got := st.activeTarget(); got != (targetInfo{"veepn", "sg"}) {
		t.Fatalf("target = %+v, want veepn/sg", got)
	}
}

func TestTUIRegionFilterNoMatchPicksOptimal(t *testing.T) {
	m, st, _, _ := newTestTUI(t)
	m, _ = typeText(m, "1")
	m, _ = pressKey(m, tea.KeyDown)
	var cmd tea.Cmd
	m, cmd = pressKey(m, tea.KeyEnter)
	m = deliver(m, cmd)
	m, _ = typeText(m, "zzz")
	if len(m.filteredRegions()) != 0 {
		t.Fatalf("zzz matched %v", m.filteredRegions())
	}
	m, cmd = pressKey(m, tea.KeyEnter)
	m = deliver(m, cmd)
	if m.err != "" {
		t.Fatalf("switch: %v", m.err)
	}
	if got := st.activeTarget(); got != (targetInfo{"urban", "us"}) {
		t.Fatalf("target = %+v, want urban default us", got)
	}
}

func TestTUIProviderWindow(t *testing.T) {
	m, st, _, _ := newTestTUI(t)
	for i := range 13 {
		st.order = append(st.order, fmt.Sprintf("p%02d", i))
	}
	m, _ = typeText(m, "1")
	view := m.View()
	if !strings.Contains(view, "p00") || strings.Contains(view, "p12") || !strings.Contains(view, "↓ 5 more") {
		t.Fatalf("provider window wrong:\n%s", view)
	}
	for range 12 {
		m, _ = pressKey(m, tea.KeyDown)
	}
	if m.choice != 12 {
		t.Fatalf("choice = %d, want 12", m.choice)
	}
	view = m.View()
	if !strings.Contains(view, "p12") || strings.Contains(view, "p00") || !strings.Contains(view, "↑ 5 more") || strings.Count(view, " more") != 1 {
		t.Fatalf("provider window scrolled wrong:\n%s", view)
	}
	// entering a provider that is not wired in the map reports an error
	var cmd tea.Cmd
	m, cmd = pressKey(m, tea.KeyEnter)
	m = deliver(m, cmd)
	if !strings.Contains(m.err, "unknown provider") {
		t.Fatalf("err = %q, want unknown provider", m.err)
	}
}

func TestTUIPortChange(t *testing.T) {
	m, st, _, _ := newTestTUI(t)
	defer st.shutdown()
	cfgPath := filepath.Join(t.TempDir(), "okvpn.json")
	if err := os.WriteFile(cfgPath, []byte(`{"listen":"127.0.0.1:10780","provider":"veepn","region":"nl"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	st.cfgPath = cfgPath

	m, _ = typeText(m, "2")
	if m.mode != modePort || m.input != "127.0.0.1:10780" {
		t.Fatalf("port mode=%v input=%q", m.mode, m.input)
	}
	// empty input is rejected without leaving the prompt
	m, _ = pressKey(m, tea.KeyCtrlU)
	m, cmd := pressKey(m, tea.KeyEnter)
	if cmd != nil || m.mode != modePort || !strings.Contains(m.err, "listen address required") {
		t.Fatalf("empty port: cmd=%v mode=%v err=%q", cmd != nil, m.mode, m.err)
	}

	// bind an ephemeral port through the TUI flow
	m, _ = typeText(m, "0")
	m, cmd = pressKey(m, tea.KeyEnter)
	if cmd == nil || !m.busy {
		t.Fatalf("port apply: cmd=%v busy=%v", cmd != nil, m.busy)
	}
	m = deliver(m, cmd)
	if m.err != "" || m.busy {
		t.Fatalf("port apply: err=%q busy=%v", m.err, m.busy)
	}
	if st.listen != "127.0.0.1:0" || st.ln == nil {
		t.Fatalf("listen=%q ln=%v", st.listen, st.ln)
	}
	if got := readConfigMap(t, cfgPath)["listen"]; got != "127.0.0.1:0" {
		t.Fatalf("saved listen = %v, want 127.0.0.1:0", got)
	}

	// a busy port must fail and leave the previous listener alive
	oldLn := st.ln
	oldListen := st.listen
	busy, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer busy.Close()
	m, _ = typeText(m, "2")
	m, _ = pressKey(m, tea.KeyCtrlU)
	m, _ = typeText(m, busy.Addr().String())
	m, cmd = pressKey(m, tea.KeyEnter)
	m = deliver(m, cmd)
	if !strings.Contains(m.err, "listen") {
		t.Fatalf("busy port err = %q", m.err)
	}
	if st.ln != oldLn || st.listen != oldListen || st.listenErr == "" {
		t.Fatalf("failed bind changed state: ln=%v listen=%q listenErr=%q", st.ln == oldLn, st.listen, st.listenErr)
	}
	if got := readConfigMap(t, cfgPath)["listen"]; got != "127.0.0.1:0" {
		t.Fatalf("failed bind changed saved listen = %v, want 127.0.0.1:0", got)
	}
	c, err := net.DialTimeout("tcp", oldLn.Addr().String(), time.Second)
	if err != nil {
		t.Fatalf("old listener dead after failed port change: %v", err)
	}
	c.Close()
}

func serverDNS(p *proxyServer) string {
	p.dnsMu.Lock()
	defer p.dnsMu.Unlock()
	return p.dnsIP
}

func TestTUIDNSInput(t *testing.T) {
	m, st, _, _ := newTestTUI(t)
	st.server = &proxyServer{up: st.up}
	cfgPath := filepath.Join(t.TempDir(), "okvpn.json")
	if err := os.WriteFile(cfgPath, []byte(`{"listen":"127.0.0.1:10780","provider":"veepn","region":"nl","dns":""}`), 0o600); err != nil {
		t.Fatal(err)
	}
	st.cfgPath = cfgPath

	m, _ = typeText(m, "3")
	if m.mode != modeDNS {
		t.Fatalf("mode = %v, want dns", m.mode)
	}
	m, _ = typeText(m, "1.1.1.1")
	m, cmd := pressKey(m, tea.KeyEnter)
	if cmd != nil || m.err != "" || m.mode != modeMain {
		t.Fatalf("set dns: cmd=%v err=%q mode=%v", cmd != nil, m.err, m.mode)
	}
	if m.dnsIP != "1.1.1.1" || serverDNS(st.server) != "1.1.1.1" {
		t.Fatalf("dns = %q / server = %q", m.dnsIP, serverDNS(st.server))
	}
	if got := readConfigMap(t, cfgPath)["dns"]; got != "1.1.1.1" {
		t.Fatalf("saved dns = %v, want 1.1.1.1", got)
	}

	// invalid IP keeps the prompt open and does not change the resolver
	m, _ = typeText(m, "3")
	if m.input != "1.1.1.1" {
		t.Fatalf("dns input prefill = %q", m.input)
	}
	m, _ = pressKey(m, tea.KeyCtrlU)
	m, _ = typeText(m, "999.1.1.1")
	m, _ = pressKey(m, tea.KeyEnter)
	if m.mode != modeDNS || !strings.Contains(m.err, "invalid IP") {
		t.Fatalf("invalid dns: mode=%v err=%q", m.mode, m.err)
	}
	if serverDNS(st.server) != "1.1.1.1" {
		t.Fatalf("resolver changed on invalid IP: %q", serverDNS(st.server))
	}
	if got := readConfigMap(t, cfgPath)["dns"]; got != "1.1.1.1" {
		t.Fatalf("invalid IP changed saved dns = %v", got)
	}

	// empty input clears the custom resolver
	m, _ = pressKey(m, tea.KeyCtrlU)
	m, _ = pressKey(m, tea.KeyEnter)
	if m.mode != modeMain || m.err != "" || m.dnsIP != "" || serverDNS(st.server) != "" {
		t.Fatalf("clear dns: mode=%v err=%q dns=%q server=%q", m.mode, m.err, m.dnsIP, serverDNS(st.server))
	}
	if got := readConfigMap(t, cfgPath)["dns"]; got != "" {
		t.Fatalf("cleared dns saved as %v, want empty", got)
	}
}

func TestTUICheckProvidersFlow(t *testing.T) {
	m, st, _, _ := newTestTUI(t)
	m, cmd := typeText(m, "5")
	if m.mode != modeCheck || cmd == nil {
		t.Fatalf("mode=%v cmd=%v", m.mode, cmd != nil)
	}
	drain := func(m model, cmd tea.Cmd) model {
		for i := 0; cmd != nil && i < 20; i++ {
			mm, next := m.Update(cmd())
			m = mm.(model)
			cmd = next
		}
		return m
	}
	m = drain(m, cmd)
	if m.checking != 0 {
		t.Fatalf("checking = %d, want 0", m.checking)
	}
	if len(m.checks) != 2 {
		t.Fatalf("checks = %v", m.checks)
	}
	for _, r := range m.checks {
		if r.OK {
			t.Fatalf("dead port reported OK: %+v", r)
		}
	}
	view := m.View()
	if !strings.Contains(view, "FAIL") || !strings.Contains(view, "0/2 providers working") {
		t.Fatalf("check view:\n%s", view)
	}

	// re-check from the check screen
	m, cmd = typeText(m, "r")
	if cmd == nil || m.checking != 2 {
		t.Fatalf("re-check: cmd=%v checking=%d", cmd != nil, m.checking)
	}
	m = drain(m, cmd)

	// esc goes back to main
	m, _ = pressKey(m, tea.KeyEsc)
	if m.mode != modeMain {
		t.Fatalf("esc: mode=%v", m.mode)
	}

	// [5] -> move to urban -> enter switches to it
	m, cmd = typeText(m, "5")
	m = drain(m, cmd)
	m, _ = pressKey(m, tea.KeyDown)
	var scmd tea.Cmd
	m, scmd = pressKey(m, tea.KeyEnter)
	m = deliver(m, scmd)
	if got := st.activeTarget(); got != (targetInfo{"urban", "us"}) {
		t.Fatalf("target = %+v, want urban/us", got)
	}
}

func TestTUIViewStatusAndErrors(t *testing.T) {
	m, _, _, _ := newTestTUI(t)
	view := m.View()
	for _, want := range []string{"veepn/nl", "127.0.0.1:10780", "system", "○ stopped", "location", "quick switch", "type <provider>/<region>"} {
		if !strings.Contains(view, want) {
			t.Fatalf("view missing %q:\n%s", want, view)
		}
	}

	m.busy = true
	m.status = "switching to urban/us..."
	view = m.View()
	if !strings.Contains(view, "switching to urban/us...") || !strings.Contains(view, spinnerFrames[0]) {
		t.Fatalf("busy view missing status/spinner:\n%s", view)
	}
	if !strings.Contains(view, "keys are disabled while switching") {
		t.Fatalf("busy view missing hint:\n%s", view)
	}
	m.spin = 3
	if !strings.Contains(m.View(), spinnerFrames[3]) {
		t.Fatal("spinner did not advance")
	}

	m.busy = false
	m.err = "boom"
	if view = m.View(); !strings.Contains(view, "! boom") {
		t.Fatalf("error not shown:\n%s", view)
	}
}

func TestTUIBusyIgnoresSwitchKeys(t *testing.T) {
	m, _, _, _ := newTestTUI(t)
	m.busy = true
	m.status = "switching to urban/us..."
	m, _ = typeText(m, "1")
	if m.mode != modeMain {
		t.Fatalf("busy allowed [1]: mode=%v", m.mode)
	}
	m, _ = typeText(m, "4")
	if m.mode != modeMain {
		t.Fatalf("busy allowed [4]: mode=%v", m.mode)
	}
	m, cmd := typeText(m, "q")
	if !m.quitting || cmd == nil {
		t.Fatalf("busy q: quitting=%v cmd=%v", m.quitting, cmd != nil)
	}
}

func TestTUICtrlCQuitsAnyMode(t *testing.T) {
	m, _, _, _ := newTestTUI(t)
	m, _ = typeText(m, "3") // DNS input
	if m.mode != modeDNS {
		t.Fatalf("mode = %v, want dns", m.mode)
	}
	m, cmd := pressKey(m, tea.KeyCtrlC)
	if !m.quitting || cmd == nil {
		t.Fatalf("ctrl+c: quitting=%v cmd=%v", m.quitting, cmd != nil)
	}
}

func TestTUIInputPrefill(t *testing.T) {
	m, st, _, _ := newTestTUI(t)
	m, _ = typeText(m, "2")
	if m.mode != modePort || m.input != st.currentListen() {
		t.Fatalf("port prefill: mode=%v input=%q", m.mode, m.input)
	}
	m, _ = pressKey(m, tea.KeyEsc)
	if m.mode != modeMain || m.input != "" {
		t.Fatalf("esc: mode=%v input=%q", m.mode, m.input)
	}
	m.dnsIP = "8.8.8.8"
	m, _ = typeText(m, "3")
	if m.mode != modeDNS || m.input != "8.8.8.8" {
		t.Fatalf("dns prefill: mode=%v input=%q", m.mode, m.input)
	}
}

func TestVisibleWindow(t *testing.T) {
	cases := []struct {
		total, choice, size, wantStart, wantEnd int
	}{
		{0, 0, 10, 0, 0},
		{5, 0, 10, 0, 5},
		{20, 0, 10, 0, 10},
		{20, 4, 10, 0, 10},
		{20, 5, 10, 0, 10},
		{20, 15, 10, 10, 20},
		{20, 19, 10, 10, 20},
		{20, -3, 10, 0, 10},
		{20, 99, 10, 10, 20},
	}
	for _, tc := range cases {
		s, e := visibleWindow(tc.total, tc.choice, tc.size)
		if s != tc.wantStart || e != tc.wantEnd {
			t.Errorf("visibleWindow(%d,%d,%d) = (%d,%d), want (%d,%d)", tc.total, tc.choice, tc.size, s, e, tc.wantStart, tc.wantEnd)
		}
	}
}

func TestNormalizeListen(t *testing.T) {
	cases := map[string]string{
		"":                "127.0.0.1:10780",
		"1080":            "127.0.0.1:1080",
		" 1080 ":          "127.0.0.1:1080",
		"0.0.0.0:8080":    "0.0.0.0:8080",
		"127.0.0.1:10780": "127.0.0.1:10780",
		"[::1]:1080":      "[::1]:1080",
	}
	for in, want := range cases {
		if got := normalizeListen(in); got != want {
			t.Errorf("normalizeListen(%q) = %q, want %q", in, got, want)
		}
	}
}

// drainCmds feeds command results into Update until no command remains.
func drainCmds(m model, cmd tea.Cmd) model {
	for i := 0; cmd != nil && i < 200; i++ {
		mm, next := m.Update(cmd())
		m = mm.(model)
		cmd = next
	}
	return m
}

func TestTUILocationProviderChecks(t *testing.T) {
	localTLSTarget(t)
	fu := startFakeUpstream(t)
	host, port := fu.addr()
	m, st, _, _ := newTestTUI(t)
	good := &fakeProvider{
		name:    "good",
		regions: []regionInfo{{ID: "nl", Name: "Netherlands", Country: "NL"}},
		servers: map[string][]serverConfig{"nl": {{Protocol: "http", Addr: []string{host}, Port: port, Region: "nl"}}},
	}
	bad := &fakeProvider{
		name:    "bad",
		regions: []regionInfo{{ID: "us", Name: "United States", Country: "US"}},
		servers: map[string][]serverConfig{"us": {{Protocol: "http", Addr: []string{"127.0.0.1"}, Port: 1, Region: "us"}}},
	}
	st.mu.Lock()
	st.providers = map[string]provider{"good": good, "bad": bad}
	st.order = []string{"good", "bad"}
	st.provider, st.region = "good", "nl"
	st.mu.Unlock()

	// [1] location starts provider probes immediately
	m, cmd := typeText(m, "1")
	if m.mode != modeProvider || cmd == nil || m.checking != 2 {
		t.Fatalf("after 1: mode=%v cmd=%v checking=%d", m.mode, cmd != nil, m.checking)
	}
	if view := m.View(); !strings.Contains(view, "checking...") {
		t.Fatalf("view missing live checking state:\n%s", view)
	}
	m = drainCmds(m, cmd)
	if m.checking != 0 || len(m.checks) != 2 {
		t.Fatalf("after probes: checking=%d checks=%v", m.checking, m.checks)
	}
	if !m.checks["good"].OK || m.checks["bad"].OK {
		t.Fatalf("probe results = %+v", m.checks)
	}
	view := m.View()
	if !strings.Contains(view, "1/2 providers working") || !strings.Contains(view, "OK") || !strings.Contains(view, "FAIL") {
		t.Fatalf("provider view missing probe status:\n%s", view)
	}

	// r re-checks all providers
	m, cmd = typeText(m, "r")
	if cmd == nil || m.checking != 2 {
		t.Fatalf("re-check: cmd=%v checking=%d", cmd != nil, m.checking)
	}
	m = drainCmds(m, cmd)

	// entering a provider loads regions and probes every region
	m, cmd = pressKey(m, tea.KeyEnter)
	if cmd == nil || !m.busy {
		t.Fatalf("enter provider: cmd=%v busy=%v", cmd != nil, m.busy)
	}
	mm, next := m.Update(cmd())
	m = mm.(model)
	if m.mode != modeRegion || m.pending != "good" {
		t.Fatalf("mode=%v pending=%q", m.mode, m.pending)
	}
	if next == nil || m.regChecking != 2 {
		t.Fatalf("region probes not started: cmd=%v regChecking=%d", next != nil, m.regChecking)
	}
	m = drainCmds(m, next)
	if m.regChecking != 0 || len(m.regChecks) != 2 {
		t.Fatalf("after region probes: regChecking=%d regChecks=%v", m.regChecking, m.regChecks)
	}
	if !m.regChecks["optimal"].OK || !m.regChecks["nl"].OK {
		t.Fatalf("region probe results = %+v", m.regChecks)
	}
	view = m.View()
	if !strings.Contains(view, "2/2 regions working") {
		t.Fatalf("region view missing summary:\n%s", view)
	}

	// ctrl+r re-checks regions
	m, cmd = sendKey(m, tea.KeyMsg{Type: tea.KeyCtrlR})
	if cmd == nil || m.regChecking != 2 {
		t.Fatalf("region re-check: cmd=%v regChecking=%d", cmd != nil, m.regChecking)
	}
	m = drainCmds(m, cmd)

	// esc cancels region probes and returns to the provider list with results
	m, _ = pressKey(m, tea.KeyEsc)
	if m.mode != modeProvider || m.regCh != nil || m.regChecking != 0 {
		t.Fatalf("esc from regions: mode=%v regCh=%v regChecking=%d", m.mode, m.regCh != nil, m.regChecking)
	}
	m, _ = pressKey(m, tea.KeyEsc)
	if m.mode != modeMain || m.checkCh != nil || m.checking != 0 {
		t.Fatalf("esc from providers: mode=%v checkCh=%v checking=%d", m.mode, m.checkCh != nil, m.checking)
	}
}

type syncBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *syncBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *syncBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

// Driving the real bubbletea loop through [1]: providers are probed live and
// the rendered frame shows their OK/FAIL status.
func TestTUIProgramLoopLocationChecks(t *testing.T) {
	localTLSTarget(t)
	fu := startFakeUpstream(t)
	host, port := fu.addr()
	m, st, _, _ := newTestTUI(t)
	good := &fakeProvider{
		name:    "good",
		regions: []regionInfo{{ID: "nl", Name: "Netherlands"}},
		servers: map[string][]serverConfig{"nl": {{Protocol: "http", Addr: []string{host}, Port: port}}},
	}
	bad := &fakeProvider{
		name:    "bad",
		regions: []regionInfo{{ID: "us", Name: "United States"}},
		servers: map[string][]serverConfig{"us": {{Protocol: "http", Addr: []string{"127.0.0.1"}, Port: 1}}},
	}
	st.mu.Lock()
	st.providers = map[string]provider{"good": good, "bad": bad}
	st.order = []string{"good", "bad"}
	st.provider, st.region = "good", "nl"
	st.mu.Unlock()

	pr, _ := io.Pipe()
	out := &syncBuffer{}
	prog := tea.NewProgram(m, tea.WithInput(pr), tea.WithOutput(out))
	done := make(chan error, 1)
	go func() {
		_, err := prog.Run()
		done <- err
	}()
	time.Sleep(150 * time.Millisecond)
	prog.Send(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune("1")})

	deadline := time.Now().Add(4 * time.Second)
	for time.Now().Before(deadline) && !strings.Contains(out.String(), "1/2 providers working") {
		time.Sleep(20 * time.Millisecond)
	}
	rendered := out.String()
	if !strings.Contains(rendered, "1/2 providers working") || !strings.Contains(rendered, "OK") || !strings.Contains(rendered, "FAIL") {
		prog.Send(tea.KeyMsg{Type: tea.KeyCtrlC})
		<-done
		t.Fatalf("rendered frames missing probe results:\n%s", rendered)
	}
	prog.Send(tea.KeyMsg{Type: tea.KeyEsc})
	prog.Send(tea.KeyMsg{Type: tea.KeyCtrlC})
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("program did not exit")
	}
}

// Driving the real bubbletea loop: quick switch must apply end to end and the
// ctrl+c path must still shut down cleanly.
func TestTUIProgramLoopQuickSwitch(t *testing.T) {
	m, st, _, _ := newTestTUI(t)
	pr, _ := io.Pipe()
	var out bytes.Buffer
	prog := tea.NewProgram(m, tea.WithInput(pr), tea.WithOutput(&out))
	done := make(chan error, 1)
	go func() {
		_, err := prog.Run()
		done <- err
	}()
	time.Sleep(150 * time.Millisecond)
	prog.Send(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune("4")})
	time.Sleep(50 * time.Millisecond)
	prog.Send(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune("urban/us")})
	prog.Send(tea.KeyMsg{Type: tea.KeyEnter})

	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) && st.activeTarget() != (targetInfo{"urban", "us"}) {
		time.Sleep(20 * time.Millisecond)
	}
	if got := st.activeTarget(); got != (targetInfo{"urban", "us"}) {
		t.Fatalf("target = %+v, want urban/us", got)
	}
	time.Sleep(100 * time.Millisecond)
	prog.Send(tea.KeyMsg{Type: tea.KeyCtrlC})
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("program did not exit on ctrl+c")
	}
	// the renderer must have shown the new target
	if !strings.Contains(out.String(), "urban/us") {
		t.Fatalf("rendered output missing new target; got %q", truncate(out.Bytes(), 200))
	}
}
