package main

import (
	"bufio"
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestServeWiresCustomDNSDialer(t *testing.T) {
	up := &upstream{}
	ps := &proxyServer{up: up, addr: "127.0.0.1:0"}
	ps.setDNS("1.1.1.1")
	done := make(chan error, 1)
	go func() { done <- ps.serve() }()
	deadline := time.Now().Add(2 * time.Second)
	for {
		up.dialerMu.Lock()
		d := up.dialer
		up.dialerMu.Unlock()
		if d != nil {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("serve() did not wire the custom-DNS dialer")
		}
		time.Sleep(5 * time.Millisecond)
	}
	ps.shutdown()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("serve() did not return after shutdown")
	}
}

// fakeUpstream is a local HTTP CONNECT proxy standing in for a VPN provider.
type fakeUpstream struct {
	ln       net.Listener
	mu       sync.Mutex
	conns    []net.Conn
	connects atomic.Int32
	dialErr  atomic.Bool
	authFail atomic.Bool // answer CONNECT with 407 (expired credentials)
}

func startFakeUpstream(t *testing.T) *fakeUpstream {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	f := &fakeUpstream{ln: ln}
	t.Cleanup(func() { ln.Close(); f.killConns() })
	go f.acceptLoop()
	return f
}

func (f *fakeUpstream) addr() (string, int) {
	a := f.ln.Addr().(*net.TCPAddr)
	return a.IP.String(), a.Port
}

func (f *fakeUpstream) killConns() {
	f.mu.Lock()
	for _, c := range f.conns {
		c.Close()
	}
	f.conns = nil
	f.mu.Unlock()
}

func (f *fakeUpstream) acceptLoop() {
	for {
		c, err := f.ln.Accept()
		if err != nil {
			return
		}
		f.mu.Lock()
		f.conns = append(f.conns, c)
		f.mu.Unlock()
		go f.handle(c)
	}
}

func (f *fakeUpstream) handle(c net.Conn) {
	br := bufio.NewReader(c)
	req, err := http.ReadRequest(br)
	if err != nil {
		c.Close()
		return
	}
	f.connects.Add(1)
	if req.Method != http.MethodConnect {
		c.Write([]byte("HTTP/1.1 400 Bad\r\n\r\n"))
		c.Close()
		return
	}
	if f.authFail.Load() {
		c.Write([]byte("HTTP/1.1 407 Proxy Authentication Required\r\nContent-Length: 0\r\n\r\n"))
		c.Close()
		return
	}
	if f.dialErr.Load() {
		c.Write([]byte("HTTP/1.1 502 Bad Gateway\r\n\r\n"))
		c.Close()
		return
	}
	target, err := net.DialTimeout("tcp", req.Host, 3*time.Second)
	if err != nil {
		c.Write([]byte("HTTP/1.1 502 Bad Gateway\r\n\r\n"))
		c.Close()
		return
	}
	c.Write([]byte("HTTP/1.1 200 Connection Established\r\n\r\n"))
	f.mu.Lock()
	f.conns = append(f.conns, target)
	f.mu.Unlock()
	relay(clientSide(c, br), target)
	target.Close()
	c.Close()
}

func startEcho(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				io.Copy(c, c) // echo until peer half-closes, then close
			}(c)
		}
	}()
	return ln.Addr().String()
}

func startTestProxy(t *testing.T, up *upstream) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ps := &proxyServer{up: up}
	t.Cleanup(ps.shutdown)
	go ps.serveOn(ln)
	return ln.Addr().String()
}

func readHTTPHead(t *testing.T, br *bufio.Reader) string {
	t.Helper()
	var head string
	for {
		line, err := br.ReadString('\n')
		if err != nil {
			t.Fatalf("reading response head: %v", err)
		}
		head += line
		if line == "\r\n" || line == "\n" {
			return head
		}
	}
}

// CONNECT clients can pipeline bytes right after the request head; those bytes
// must reach the tunnel, and a write-half-close must not truncate the response.
func TestHTTPConnectPipelinedAndHalfClose(t *testing.T) {
	echo := startEcho(t)
	fu := startFakeUpstream(t)
	host, port := fu.addr()
	up := &upstream{}
	up.swap([]serverConfig{{Protocol: "http", Addr: []string{host}, Port: port}})
	proxyAddr := startTestProxy(t, up)

	c, err := net.DialTimeout("tcp", proxyAddr, 3*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := c.Write([]byte("CONNECT " + echo + " HTTP/1.1\r\nHost: " + echo + "\r\n\r\nping")); err != nil {
		t.Fatal(err)
	}
	br := bufio.NewReader(c)
	head := readHTTPHead(t, br)
	if len(head) < 12 || head[:12] != "HTTP/1.1 200" {
		t.Fatalf("CONNECT reply = %q", head)
	}
	buf := make([]byte, 4)
	if _, err := io.ReadFull(br, buf); err != nil || string(buf) != "ping" {
		t.Fatalf("echo through tunnel = %q, err=%v", buf, err)
	}
	c.(*net.TCPConn).CloseWrite()
	rest, err := io.ReadAll(br)
	if err != nil {
		t.Fatalf("after half-close: %v", err)
	}
	if len(rest) != 0 {
		t.Fatalf("unexpected extra bytes: %q", rest)
	}
}

func TestSOCKS5TunnelPipelinedAndHalfClose(t *testing.T) {
	echo := startEcho(t)
	fu := startFakeUpstream(t)
	host, port := fu.addr()
	up := &upstream{}
	up.swap([]serverConfig{{Protocol: "http", Addr: []string{host}, Port: port}})
	proxyAddr := startTestProxy(t, up)

	c, err := net.DialTimeout("tcp", proxyAddr, 3*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(5 * time.Second))
	c.Write([]byte{5, 1, 0})
	greet := make([]byte, 2)
	if _, err := io.ReadFull(c, greet); err != nil || greet[1] != 0 {
		t.Fatalf("socks greeting: %v %v", greet, err)
	}
	h, ps, _ := net.SplitHostPort(echo)
	pn, _ := strconv.Atoi(ps)
	req := []byte{5, 1, 0, 3, byte(len(h))}
	req = append(req, h...)
	req = append(req, byte(pn>>8), byte(pn))
	req = append(req, []byte("pong")...) // pipelined early data
	c.Write(req)
	hdr := make([]byte, 10)
	if _, err := io.ReadFull(c, hdr); err != nil || hdr[1] != 0 {
		t.Fatalf("socks reply: %v err=%v", hdr, err)
	}
	buf := make([]byte, 4)
	if _, err := io.ReadFull(c, buf); err != nil || string(buf) != "pong" {
		t.Fatalf("echo through tunnel = %q, err=%v", buf, err)
	}
	c.(*net.TCPConn).CloseWrite()
	if rest, err := io.ReadAll(c); err != nil || len(rest) != 0 {
		t.Fatalf("after half-close rest=%q err=%v", rest, err)
	}
}

// Plain-HTTP proxying: credentials are stripped, the origin sees a single
// request, and the proxy closes the client conn afterwards (Connection: close).
func TestPlainHTTPProxyStripsProxyHeaders(t *testing.T) {
	var gotAuth, gotProxyConn atomic.Value
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotAuth.Store(r.Header.Get("Proxy-Authorization"))
		gotProxyConn.Store(r.Header.Get("Proxy-Connection"))
		if r.URL.Path != "/hello" {
			t.Errorf("path = %q", r.URL.Path)
		}
		w.Write([]byte("ok"))
	}))
	defer target.Close()
	tAddr := target.Listener.Addr().String()

	fu := startFakeUpstream(t)
	host, port := fu.addr()
	up := &upstream{}
	up.swap([]serverConfig{{Protocol: "http", Addr: []string{host}, Port: port}})
	proxyAddr := startTestProxy(t, up)

	c, err := net.DialTimeout("tcp", proxyAddr, 3*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(5 * time.Second))
	req := "GET http://" + tAddr + "/hello HTTP/1.1\r\nHost: " + tAddr +
		"\r\nProxy-Authorization: Basic c2VjcmV0\r\nProxy-Connection: keep-alive\r\n\r\n"
	if _, err := c.Write([]byte(req)); err != nil {
		t.Fatal(err)
	}
	resp, err := http.ReadResponse(bufio.NewReader(c), nil)
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != 200 || string(body) != "ok" {
		t.Fatalf("status=%d body=%q", resp.StatusCode, body)
	}
	if v := gotAuth.Load(); v != nil && v.(string) != "" {
		t.Fatalf("Proxy-Authorization leaked to origin: %q", v)
	}
	if v := gotProxyConn.Load(); v != nil && v.(string) != "" {
		t.Fatalf("Proxy-Connection leaked to origin: %q", v)
	}
	// the proxy must close after the single response, not hang on keep-alive
	if _, err := io.ReadAll(c); err != nil {
		t.Fatalf("connection did not close cleanly: %v", err)
	}
}

// Concurrent failures must share one credential refresh, and failed refreshes
// must not be retried in a storm.
func TestUpstreamRefreshDedup(t *testing.T) {
	up := &upstream{}
	var calls atomic.Int32
	up.setRefresher(func(ctx context.Context) ([]serverConfig, error) {
		calls.Add(1)
		time.Sleep(60 * time.Millisecond)
		return []serverConfig{{Protocol: "http", Addr: []string{"127.0.0.1"}, Port: 1}}, nil
	})
	var wg sync.WaitGroup
	res := make([]bool, 8)
	for i := range res {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			res[i] = up.tryRefresh()
		}(i)
	}
	wg.Wait()
	if got := calls.Load(); got != 1 {
		t.Fatalf("refresher called %d times, want 1", got)
	}
	for i, ok := range res {
		if !ok {
			t.Fatalf("caller %d got false, want true", i)
		}
	}

	failUp := &upstream{}
	var failCalls atomic.Int32
	failUp.setRefresher(func(ctx context.Context) ([]serverConfig, error) {
		failCalls.Add(1)
		time.Sleep(60 * time.Millisecond)
		return nil, errors.New("boom")
	})
	for i := range 5 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if failUp.tryRefresh() {
				t.Errorf("failed refresh returned true (caller %d)", i)
			}
		}()
	}
	wg.Wait()
	if got := failCalls.Load(); got != 1 {
		t.Fatalf("failed refresher called %d times, want 1", got)
	}
}

func TestNextSkipsBadServerAndFallsBack(t *testing.T) {
	a := serverConfig{Protocol: "http", Addr: []string{"127.0.0.1"}, Port: 1}
	b := serverConfig{Protocol: "http", Addr: []string{"127.0.0.1"}, Port: 2}
	up := &upstream{servers: []serverConfig{a, b}}

	up.markBad("127.0.0.1", 1)
	got := up.next(3)
	if len(got) != 1 || got[0].Port != 2 {
		t.Fatalf("next after marking a bad = %+v, want only port 2", got)
	}
	up.markBad("127.0.0.1", 2)
	got = up.next(3)
	if len(got) != 2 {
		t.Fatalf("next with all bad = %d servers, want fallback to both", len(got))
	}
}

func TestClientHandshakeTimeout(t *testing.T) {
	old := clientTimeout
	clientTimeout = 150 * time.Millisecond
	t.Cleanup(func() { clientTimeout = old })

	up := &upstream{}
	proxyAddr := startTestProxy(t, up)
	c, err := net.DialTimeout("tcp", proxyAddr, 3*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	c.SetReadDeadline(time.Now().Add(3 * time.Second))
	start := time.Now()
	buf := make([]byte, 1)
	if _, err := c.Read(buf); err == nil {
		t.Fatal("silent client connection was not closed")
	}
	if d := time.Since(start); d > 2*time.Second {
		t.Fatalf("silent client held for %s, want ~150ms", d)
	}
}

// Warm conns killed by the upstream (idle timeout) must fall back to a fresh dial.
func TestWarmPoolStaleConnFallsBack(t *testing.T) {
	echo := startEcho(t)
	fu := startFakeUpstream(t)
	host, port := fu.addr()
	up := &upstream{}
	up.swap([]serverConfig{{Protocol: "http", Addr: []string{host}, Port: port}})
	t.Cleanup(up.dropWarm)

	deadline := time.Now().Add(3 * time.Second)
	for {
		up.warmMu.Lock()
		n := len(up.warm)
		up.warmMu.Unlock()
		if n > 0 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("warm pool never filled")
		}
		time.Sleep(10 * time.Millisecond)
	}
	fu.killConns() // upstream drops idle TLS/TCP conns
	time.Sleep(50 * time.Millisecond)

	conn, err := up.dialOnce(echo)
	if err != nil {
		t.Fatalf("dialOnce after stale warm conns: %v", err)
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(3 * time.Second))
	conn.Write([]byte("hi"))
	buf := make([]byte, 2)
	if _, err := io.ReadFull(conn, buf); err != nil || string(buf) != "hi" {
		t.Fatalf("echo = %q err=%v", buf, err)
	}
}

// Expired credentials (407) must trigger one provider refresh and a retry with
// the fresh server list, even when the first attempt went through a warm conn.
func TestDialRefreshesOn407(t *testing.T) {
	echo := startEcho(t)
	bad := startFakeUpstream(t)
	bad.authFail.Store(true)
	good := startFakeUpstream(t)
	badHost, badPort := bad.addr()
	goodHost, goodPort := good.addr()

	up := &upstream{}
	up.swap([]serverConfig{{Protocol: "http", Addr: []string{badHost}, Port: badPort, Username: "u", Password: "old"}})
	t.Cleanup(up.dropWarm)
	var refreshes atomic.Int32
	up.setRefresher(func(ctx context.Context) ([]serverConfig, error) {
		refreshes.Add(1)
		return []serverConfig{{Protocol: "http", Addr: []string{goodHost}, Port: goodPort, Username: "u", Password: "new"}}, nil
	})

	conn, err := up.dial(echo)
	if err != nil {
		t.Fatalf("dial after 407: %v", err)
	}
	defer conn.Close()
	if got := refreshes.Load(); got != 1 {
		t.Fatalf("refreshes = %d, want 1", got)
	}
	conn.SetDeadline(time.Now().Add(3 * time.Second))
	conn.Write([]byte("hi"))
	buf := make([]byte, 2)
	if _, err := io.ReadFull(conn, buf); err != nil || string(buf) != "hi" {
		t.Fatalf("echo = %q err=%v", buf, err)
	}
}

// A non-auth refusal from the upstream (502) must not trigger a credential
// refresh.
func TestDialStatusErrorSkipsRefresh(t *testing.T) {
	bad := startFakeUpstream(t)
	bad.dialErr.Store(true)
	host, port := bad.addr()
	up := &upstream{}
	up.swap([]serverConfig{{Protocol: "http", Addr: []string{host}, Port: port}})
	t.Cleanup(up.dropWarm)
	var refreshes atomic.Int32
	up.setRefresher(func(ctx context.Context) ([]serverConfig, error) {
		refreshes.Add(1)
		return nil, errors.New("should not be called")
	})
	if _, err := up.dial("127.0.0.1:1"); err == nil {
		t.Fatal("expected dial error from 502 upstream")
	}
	if got := refreshes.Load(); got != 0 {
		t.Fatalf("refreshes = %d, want 0 for a non-auth refusal", got)
	}
}

// Dial traffic must stay race-free while the server list is hot-swapped
// (TUI region/provider switch drops the warm pool mid-flight).
func TestConcurrentDialAndSwap(t *testing.T) {
	echo := startEcho(t)
	fu := startFakeUpstream(t)
	host, port := fu.addr()
	servers := []serverConfig{{Protocol: "http", Addr: []string{host}, Port: port}}
	up := &upstream{}
	up.swap(servers)
	t.Cleanup(up.dropWarm)

	var wg sync.WaitGroup
	for range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for range 15 {
				c, err := up.dial(echo)
				if err != nil {
					t.Errorf("dial: %v", err)
					return
				}
				c.SetDeadline(time.Now().Add(3 * time.Second))
				c.Write([]byte("x"))
				buf := make([]byte, 1)
				if _, err := io.ReadFull(c, buf); err != nil {
					t.Errorf("echo: %v", err)
				}
				c.Close()
			}
		}()
	}
	for range 5 {
		up.swap(servers)
		time.Sleep(20 * time.Millisecond)
	}
	wg.Wait()
}
