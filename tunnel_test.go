package main

import (
	"context"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	tea "github.com/charmbracelet/bubbletea"
)

func TestConfigStateField(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "cfg.json")
	if err := os.WriteFile(path, []byte(`{"state":"stopped"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, _, err := loadConfig(path, dir)
	if err != nil || cfg.State != stateStopped {
		t.Fatalf("state load: cfg.State=%q err=%v", cfg.State, err)
	}
	if err := os.WriteFile(path, []byte(`{}`), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, _, err = loadConfig(path, dir)
	if err != nil || cfg.State != stateRunning {
		t.Fatalf("default state: cfg.State=%q err=%v", cfg.State, err)
	}
	if err := os.WriteFile(path, []byte(`{"state":"paused"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, _, err := loadConfig(path, dir); err == nil || !strings.Contains(err.Error(), "invalid state") {
		t.Fatalf("invalid state: err=%v", err)
	}
	tplPath, err := writeConfigTemplate(dir)
	if err != nil {
		t.Fatal(err)
	}
	if got := readConfigMap(t, tplPath)["state"]; got != stateRunning {
		t.Fatalf("template state = %v, want running", got)
	}
}

func dialFails(addr string) bool {
	c, err := net.DialTimeout("tcp", addr, 150*time.Millisecond)
	if err == nil {
		c.Close()
		return false
	}
	return true
}

func TestTunnelStartStopRestartPersistsState(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "okvpn.json")
	if err := os.WriteFile(cfgPath, []byte(`{"listen":"127.0.0.1:0","state":"stopped","provider":"veepn","region":"nl"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	st := &tuiState{up: &upstream{}, cfgPath: cfgPath, listen: "127.0.0.1:0", state: stateStopped}
	defer st.shutdown()

	if st.isRunning() {
		t.Fatal("tunnel should start stopped")
	}
	if err := st.startTunnel(); err != nil {
		t.Fatalf("startTunnel: %v", err)
	}
	if !st.isRunning() {
		t.Fatal("tunnel not running after start")
	}
	if got := readConfigMap(t, cfgPath)["state"]; got != stateRunning {
		t.Fatalf("saved state after start = %v", got)
	}
	st.mu.Lock()
	addr := st.ln.Addr().String()
	st.mu.Unlock()

	c, err := net.DialTimeout("tcp", addr, time.Second)
	if err != nil {
		t.Fatalf("listener not reachable after start: %v", err)
	}
	// keep the connection open across stop/restart to verify active conns are closed
	defer c.Close()
	if err := st.stopTunnel(); err != nil {
		t.Fatalf("stopTunnel: %v", err)
	}
	if st.isRunning() {
		t.Fatal("tunnel still running after stop")
	}
	if got := readConfigMap(t, cfgPath)["state"]; got != stateStopped {
		t.Fatalf("saved state after stop = %v", got)
	}
	c.SetReadDeadline(time.Now().Add(2 * time.Second))
	if _, err := c.Read(make([]byte, 1)); err == nil {
		t.Fatal("active connection survived stop")
	}
	deadline := time.Now().Add(time.Second)
	for !dialFails(addr) && time.Now().Before(deadline) {
		time.Sleep(20 * time.Millisecond)
	}
	if !dialFails(addr) {
		t.Fatal("listener still reachable after stop")
	}

	if err := st.restartTunnel(); err != nil {
		t.Fatalf("restartTunnel while stopped: %v", err)
	}
	if !st.isRunning() || readConfigMap(t, cfgPath)["state"] != stateRunning {
		t.Fatal("restart from stopped did not start tunnel")
	}
	st.mu.Lock()
	addr2 := st.ln.Addr().String()
	st.mu.Unlock()
	c2, err := net.DialTimeout("tcp", addr2, time.Second)
	if err != nil {
		t.Fatalf("listener not reachable after restart: %v", err)
	}
	defer c2.Close()
	if err := st.restartTunnel(); err != nil {
		t.Fatalf("restartTunnel: %v", err)
	}
	c2.SetReadDeadline(time.Now().Add(2 * time.Second))
	if _, err := c2.Read(make([]byte, 1)); err == nil {
		t.Fatal("active connection survived restart")
	}
}

func TestTUIStartStopRestartKeys(t *testing.T) {
	m, st, _, _ := newTestTUI(t)
	st.listen = "127.0.0.1:0"
	st.cfgPath = filepath.Join(t.TempDir(), "okvpn.json")
	if err := os.WriteFile(st.cfgPath, []byte(`{"listen":"127.0.0.1:0","state":"stopped","provider":"veepn","region":"nl"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	defer st.shutdown()

	key := func(r rune) tea.KeyMsg { return tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{r}} }

	var cmd tea.Cmd
	m, cmd = sendKey(m, key('s'))
	if cmd == nil {
		t.Fatal("start key returned nil command")
	}
	m = deliver(m, cmd)
	if m.busy || !st.isRunning() {
		t.Fatalf("start key: busy=%v running=%v err=%q", m.busy, st.isRunning(), m.err)
	}
	if got := readConfigMap(t, st.cfgPath)["state"]; got != stateRunning {
		t.Fatalf("state after TUI start = %v", got)
	}
	if view := m.View(); !strings.Contains(view, "stop tunnel") {
		t.Fatalf("view missing stop control:\n%s", view)
	}

	m, cmd = sendKey(m, key('r'))
	if cmd == nil {
		t.Fatal("restart key returned nil command")
	}
	m = deliver(m, cmd)
	if m.busy || !st.isRunning() || m.err != "" {
		t.Fatalf("restart key: busy=%v running=%v err=%q", m.busy, st.isRunning(), m.err)
	}

	m, cmd = sendKey(m, key('s'))
	if cmd == nil {
		t.Fatal("stop key returned nil command")
	}
	m = deliver(m, cmd)
	if m.busy || st.isRunning() || m.err != "" {
		t.Fatalf("stop key: busy=%v running=%v err=%q", m.busy, st.isRunning(), m.err)
	}
	if got := readConfigMap(t, st.cfgPath)["state"]; got != stateStopped {
		t.Fatalf("state after TUI stop = %v", got)
	}
	if view := m.View(); !strings.Contains(view, "start tunnel") {
		t.Fatalf("view missing start control:\n%s", view)
	}
}

func TestRunProxyHeadlessStoppedState(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cfg := appConfig{Listen: "127.0.0.1:10786", State: stateStopped}
	up := &upstream{}
	ps := &proxyServer{up: up, addr: cfg.Listen}
	done := make(chan struct{})
	go func() {
		runProxy(ctx, ps, cfg, up, uiInit{}, true)
		close(done)
	}()
	time.Sleep(100 * time.Millisecond)
	if !dialFails(cfg.Listen) {
		cancel()
		t.Fatal("stopped headless mode opened a listener")
	}
	cancel()
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("headless stopped state did not exit on cancel")
	}
}
