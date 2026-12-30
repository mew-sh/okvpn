package main

import (
	"context"
	"io"
	"net"
	"testing"
	"time"

	tea "github.com/charmbracelet/bubbletea"
)

func waitListen(t *testing.T, addr string) net.Conn {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		c, err := net.DialTimeout("tcp", addr, 500*time.Millisecond)
		if err == nil {
			return c
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatalf("server never listened on %s", addr)
	return nil
}

func TestGracefulShutdownClosesConnsAndListener(t *testing.T) {
	ps := &proxyServer{up: &upstream{}, addr: "127.0.0.1:10786"}
	errCh := make(chan error, 1)
	go func() { errCh <- ps.serve() }()

	held := waitListen(t, "127.0.0.1:10786")
	defer held.Close()
	// leave a connection mid-handshake: handler blocks on Peek
	time.Sleep(100 * time.Millisecond)

	ps.shutdown()

	select {
	case err := <-errCh:
		if err != nil {
			t.Fatalf("serve returned error: %v", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("serve did not return after shutdown")
	}

	held.SetReadDeadline(time.Now().Add(time.Second))
	buf := make([]byte, 1)
	if _, err := held.Read(buf); err == nil {
		t.Fatal("held connection still open after shutdown")
	}

	if c, err := net.DialTimeout("tcp", "127.0.0.1:10786", time.Second); err == nil {
		c.Close()
		t.Fatal("port still bound after shutdown")
	}
}

func TestRunProxyHeadlessCancel(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cfg := appConfig{Listen: "127.0.0.1:10787"}
	up := &upstream{}
	ps := &proxyServer{up: up, addr: cfg.Listen}
	done := make(chan struct{})
	go func() {
		runProxy(ctx, ps, cfg, up, uiInit{}, true)
		close(done)
	}()

	c := waitListen(t, "127.0.0.1:10787")
	c.Close()
	cancel()

	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("runProxy did not exit after context cancel")
	}
	if c, err := net.DialTimeout("tcp", "127.0.0.1:10787", time.Second); err == nil {
		c.Close()
		t.Fatal("port still bound after runProxy exit")
	}
}

func TestTUICtrlCQuitsAndShutsDown(t *testing.T) {
	st := &tuiState{up: &upstream{}, listen: "127.0.0.1:10788", region: "nl"}
	if err := st.restartListener("127.0.0.1:10788"); err != nil {
		t.Fatal(err)
	}
	defer st.shutdown()

	m := model{ctx: context.Background(), st: st}
	pr, _ := io.Pipe()
	p := tea.NewProgram(m, tea.WithInput(pr), tea.WithoutRenderer())
	done := make(chan error, 1)
	go func() {
		_, err := p.Run()
		done <- err
	}()
	time.Sleep(200 * time.Millisecond)
	p.Send(tea.KeyMsg{Type: tea.KeyCtrlC})
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("ctrl+c did not quit TUI")
	}

	// after quit, TUI shutdown must free the listener
	st.shutdown()
	if c, err := net.DialTimeout("tcp", "127.0.0.1:10788", time.Second); err == nil {
		c.Close()
		t.Fatal("port still bound after TUI shutdown")
	}
}
