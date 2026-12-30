package main

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"
)

type emptyServersProvider struct{}

func (emptyServersProvider) Name() string { return "empty" }
func (emptyServersProvider) Regions(context.Context) ([]regionInfo, error) {
	return nil, nil
}
func (emptyServersProvider) DefaultRegion(context.Context) (regionInfo, error) {
	return regionInfo{ID: "x"}, nil
}
func (emptyServersProvider) Servers(context.Context, string) ([]serverConfig, error) {
	return nil, nil
}

// localTLSTarget starts a throwaway TLS server and points checkTarget at it.
func localTLSTarget(t *testing.T) {
	t.Helper()
	srv := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	t.Cleanup(srv.Close)
	old := checkTarget
	checkTarget = strings.TrimPrefix(srv.URL, "https://")
	t.Cleanup(func() { checkTarget = old })
}

func TestCheckProviderOK(t *testing.T) {
	localTLSTarget(t)
	fu := startFakeUpstream(t)
	host, port := fu.addr()
	p := &fakeProvider{
		name:    "veepn",
		regions: []regionInfo{{ID: "nl", Name: "Amsterdam", Country: "NL"}},
		servers: map[string][]serverConfig{"nl": {{Protocol: "http", Addr: []string{host}, Port: port, Region: "nl"}}},
	}
	res := checkProvider(context.Background(), p)
	if !res.OK {
		t.Fatalf("check failed: %+v", res)
	}
	if res.Provider != "veepn" || res.Region != "nl" || res.Latency <= 0 {
		t.Fatalf("unexpected result: %+v", res)
	}
}

func TestCheckProviderFailures(t *testing.T) {
	localTLSTarget(t)
	ctx := context.Background()

	t.Run("region", func(t *testing.T) {
		p := &fakeProvider{name: "x", regErr: errors.New("denied")}
		res := checkProvider(ctx, p)
		if res.OK || !strings.Contains(res.Detail, "region:") {
			t.Fatalf("result = %+v", res)
		}
	})
	t.Run("servers", func(t *testing.T) {
		p := &fakeProvider{name: "x", regions: []regionInfo{{ID: "nl"}}, srvErr: errors.New("boom")}
		res := checkProvider(ctx, p)
		if res.OK || !strings.Contains(res.Detail, "servers:") {
			t.Fatalf("result = %+v", res)
		}
	})
	t.Run("no servers", func(t *testing.T) {
		res := checkProvider(ctx, emptyServersProvider{})
		if res.OK || res.Detail != "no servers" {
			t.Fatalf("result = %+v", res)
		}
	})
	t.Run("connect refused", func(t *testing.T) {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		port := ln.Addr().(*net.TCPAddr).Port
		ln.Close()
		p := &fakeProvider{
			name:    "x",
			regions: []regionInfo{{ID: "nl"}},
			servers: map[string][]serverConfig{"nl": {{Protocol: "http", Addr: []string{"127.0.0.1"}, Port: port}}},
		}
		res := checkProvider(ctx, p)
		if res.OK || res.Detail == "" {
			t.Fatalf("result = %+v", res)
		}
	})
	t.Run("upstream 407", func(t *testing.T) {
		fu := startFakeUpstream(t)
		fu.authFail.Store(true)
		host, port := fu.addr()
		p := &fakeProvider{
			name:    "x",
			regions: []regionInfo{{ID: "nl"}},
			servers: map[string][]serverConfig{"nl": {{Protocol: "http", Addr: []string{host}, Port: port, Username: "u", Password: "p"}}},
		}
		res := checkProvider(ctx, p)
		if res.OK || !strings.Contains(res.Detail, "407") {
			t.Fatalf("result = %+v", res)
		}
	})
}

func TestPickBestProvider(t *testing.T) {
	results := map[string]checkResult{
		"a": {Provider: "a", OK: true, Latency: 200 * time.Millisecond},
		"b": {Provider: "b", OK: true, Latency: 100 * time.Millisecond},
		"c": {Provider: "c", OK: false, Latency: time.Millisecond},
	}
	name, best, ok := pickBestProvider(results, []string{"a", "b", "c"})
	if !ok || name != "b" || best.Latency != 100*time.Millisecond {
		t.Fatalf("pick = %q %+v ok=%v, want b/100ms", name, best, ok)
	}
	// ties keep the configured order
	tie := map[string]checkResult{
		"a": {OK: true, Latency: time.Second},
		"b": {OK: true, Latency: time.Second},
	}
	if name, _, ok := pickBestProvider(tie, []string{"a", "b"}); !ok || name != "a" {
		t.Fatalf("tie pick = %q ok=%v, want a", name, ok)
	}
	if _, _, ok := pickBestProvider(map[string]checkResult{"c": {OK: false}}, []string{"c"}); ok {
		t.Fatal("picked a failing provider")
	}
}

func TestCheckProviderUsesDialer(t *testing.T) {
	localTLSTarget(t)
	fu := startFakeUpstream(t)
	host, port := fu.addr()
	p := &fakeProvider{
		name:    "dial",
		regions: []regionInfo{{ID: "nl", Name: "Netherlands"}},
		servers: map[string][]serverConfig{"nl": {{Protocol: "http", Addr: []string{"provider.invalid"}, Port: 443, Region: "nl"}}},
	}
	calls := 0
	dialer := func(h, portStr string) (net.Conn, error) {
		calls++
		if h != "provider.invalid" {
			return nil, fmt.Errorf("unexpected host %q", h)
		}
		if portStr != "443" {
			return nil, fmt.Errorf("unexpected port %q", portStr)
		}
		return net.Dial("tcp", net.JoinHostPort(host, strconv.Itoa(port)))
	}
	res := checkProviderWithDialer(context.Background(), p, dialer)
	if !res.OK || calls == 0 {
		t.Fatalf("result=%+v dialer calls=%d", res, calls)
	}
}

func TestCheckRegionWithDialer(t *testing.T) {
	localTLSTarget(t)
	fu := startFakeUpstream(t)
	host, port := fu.addr()
	good := []serverConfig{{Protocol: "http", Addr: []string{host}, Port: port}}
	p := &fakeProvider{
		name:    "x",
		regions: []regionInfo{{ID: "nl", Name: "Netherlands"}, {ID: "sg", Name: "Singapore"}},
		servers: map[string][]serverConfig{"nl": good, "sg": good},
	}
	res := checkRegionWithDialer(context.Background(), p, "sg", nil)
	if !res.OK || res.Region != "sg" {
		t.Fatalf("sg result = %+v", res)
	}
	res = checkRegionWithDialer(context.Background(), p, "optimal", nil)
	if !res.OK || res.Region != "nl" {
		t.Fatalf("optimal result = %+v", res)
	}
	res = checkRegionWithDialer(context.Background(), p, "zz", nil)
	if res.OK || !strings.Contains(res.Detail, "servers:") {
		t.Fatalf("unknown region result = %+v", res)
	}
}

func TestProbeProvidersAndPickBest(t *testing.T) {
	localTLSTarget(t)
	fu := startFakeUpstream(t)
	host, port := fu.addr()
	good := &fakeProvider{
		name:    "good",
		regions: []regionInfo{{ID: "nl"}},
		servers: map[string][]serverConfig{"nl": {{Protocol: "http", Addr: []string{host}, Port: port}}},
	}
	bad := &fakeProvider{name: "bad", regErr: errors.New("down")}
	provs := map[string]provider{"good": good, "bad": bad}
	results := probeProviders(context.Background(), provs, []string{"bad", "good"}, nil, 5*time.Second)
	if len(results) != 2 || !results["good"].OK || results["bad"].OK {
		t.Fatalf("probe results = %+v", results)
	}
	name, best, ok := pickBestProvider(results, []string{"bad", "good"})
	if !ok || name != "good" || !best.OK {
		t.Fatalf("pick = %q %+v ok=%v", name, best, ok)
	}
}

type delayProvider struct {
	*fakeProvider
	delay time.Duration
}

func (d *delayProvider) DefaultRegion(ctx context.Context) (regionInfo, error) {
	select {
	case <-time.After(d.delay):
	case <-ctx.Done():
		return regionInfo{}, ctx.Err()
	}
	return d.fakeProvider.DefaultRegion(ctx)
}

func TestAutoSelectProvider(t *testing.T) {
	localTLSTarget(t)
	fu := startFakeUpstream(t)
	host, port := fu.addr()
	srv := []serverConfig{{Protocol: "http", Addr: []string{host}, Port: port}}
	fast := &fakeProvider{name: "fast", regions: []regionInfo{{ID: "nl"}}, servers: map[string][]serverConfig{"nl": srv}}
	slow := &delayProvider{
		fakeProvider: &fakeProvider{name: "slow", regions: []regionInfo{{ID: "nl"}}, servers: map[string][]serverConfig{"nl": srv}},
		delay:        2 * time.Second,
	}
	bad := &fakeProvider{name: "bad", regErr: errors.New("down")}
	provs := map[string]provider{"fast": fast, "slow": slow, "bad": bad}
	name, best, results, ok := autoSelectProvider(context.Background(), provs, []string{"bad", "slow", "fast"}, nil, 5*time.Second)
	if !ok || name != "fast" || !best.OK {
		t.Fatalf("auto pick = %q %+v ok=%v", name, best, ok)
	}
	if _, got := results["slow"]; got {
		t.Fatal("autoSelectProvider waited for a slower probe instead of returning early")
	}

	// no working provider
	bad2 := &fakeProvider{name: "bad2", regErr: errors.New("down")}
	if _, _, _, ok := autoSelectProvider(context.Background(), map[string]provider{"bad2": bad2}, []string{"bad2"}, nil, 2*time.Second); ok {
		t.Fatal("autoSelectProvider succeeded with no working provider")
	}
}

func TestRunChecks(t *testing.T) {
	localTLSTarget(t)
	fu := startFakeUpstream(t)
	host, port := fu.addr()
	good := &fakeProvider{
		name:    "good",
		regions: []regionInfo{{ID: "nl"}},
		servers: map[string][]serverConfig{"nl": {{Protocol: "http", Addr: []string{host}, Port: port}}},
	}
	bad := &fakeProvider{name: "bad", regErr: errors.New("down")}

	if !runChecks(context.Background(), map[string]provider{"good": good, "bad": bad}, []string{"good", "bad"}) {
		t.Fatal("runChecks = false, want true (one provider works)")
	}
	if runChecks(context.Background(), map[string]provider{"bad": bad}, []string{"bad"}) {
		t.Fatal("runChecks = true with no working provider")
	}
}
