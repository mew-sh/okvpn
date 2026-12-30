package main

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"time"
)

// checkTarget is the endpoint used to prove an upstream tunnel carries
// traffic. It is a var so tests can point it at a local server.
var checkTarget = "www.cloudflare.com:443"

const (
	checkTimeout           = 30 * time.Second // -check / TUI [5] / [1] provider list
	autoCheckTimeout       = 12 * time.Second // startup auto-selection per provider
	regionCheckTimeout     = 8 * time.Second  // TUI region list per region
	regionCheckConcurrency = 8
)

// checkResult is the outcome of probing one provider (or one region).
type checkResult struct {
	Provider   string
	Region     string
	RegionName string
	OK         bool
	Latency    time.Duration
	Detail     string
}

type dialFunc func(host, port string) (net.Conn, error)

// checkProvider verifies one provider end to end: default region -> server
// list -> real tunnel (upstream CONNECT + TLS handshake to checkTarget).
func checkProvider(ctx context.Context, p provider) checkResult {
	return checkProviderWithDialer(ctx, p, nil)
}

// checkProviderWithDialer is checkProvider using a custom dialer (configured
// DNS) for provider host resolution, so a bad resolver also fails the probe.
func checkProviderWithDialer(ctx context.Context, p provider, dialer dialFunc) checkResult {
	start := time.Now()
	res := checkResult{Provider: p.Name()}
	ctx, cancel := context.WithTimeout(ctx, checkTimeout)
	defer cancel()

	ri, err := p.DefaultRegion(ctx)
	if err != nil {
		res.Detail = "region: " + err.Error()
		res.Latency = time.Since(start)
		return res
	}
	res.Region = ri.ID
	res.RegionName = ri.Name
	return checkServers(ctx, res, p, ri.ID, dialer, start)
}

// checkRegionWithDialer verifies one region of a provider. region "" or
// "optimal" resolves to the provider's default region. The result keeps the
// requested region in RegionKey via the caller; Region holds the resolved id.
func checkRegionWithDialer(ctx context.Context, p provider, region string, dialer dialFunc) checkResult {
	start := time.Now()
	res := checkResult{Provider: p.Name(), Region: region}
	ctx, cancel := context.WithTimeout(ctx, regionCheckTimeout)
	defer cancel()

	if region == "" || region == "optimal" {
		ri, err := p.DefaultRegion(ctx)
		if err != nil {
			res.Detail = "region: " + err.Error()
			res.Latency = time.Since(start)
			return res
		}
		res.Region = ri.ID
		res.RegionName = ri.Name
	}
	regionID := res.Region
	return checkServers(ctx, res, p, regionID, dialer, start)
}

// checkServers fetches the region's server list and proves the tunnel works:
// upstream CONNECT + TLS handshake to checkTarget.
func checkServers(ctx context.Context, res checkResult, p provider, regionID string, dialer dialFunc, start time.Time) checkResult {
	servers, err := p.Servers(ctx, regionID)
	if err != nil {
		res.Detail = "servers: " + err.Error()
		res.Latency = time.Since(start)
		return res
	}
	if len(servers) == 0 {
		res.Detail = "no servers"
		res.Latency = time.Since(start)
		return res
	}
	// throwaway upstream: no warm pool, no credential refresh side effects
	u := &upstream{servers: servers}
	u.setDialer(func(host, port string) (net.Conn, error) {
		return dialWithContext(ctx, dialer, host, port)
	})
	var conn net.Conn
	var lastErr error
	for _, sc := range u.next(maxUpstream) {
		c, err := u.dialFresh(sc, checkTarget)
		if err != nil {
			lastErr = err
			continue
		}
		conn = c
		break
	}
	if conn == nil {
		if lastErr == nil {
			lastErr = errors.New("no upstream servers")
		}
		res.Detail = lastErr.Error()
		res.Latency = time.Since(start)
		return res
	}
	defer conn.Close()
	host, _, _ := net.SplitHostPort(checkTarget)
	// reachability probe only: certificate validity is not what we're measuring
	tc := tls.Client(conn, &tls.Config{ServerName: host, InsecureSkipVerify: true})
	hctx, hcancel := context.WithTimeout(ctx, 8*time.Second)
	defer hcancel()
	if err := tc.HandshakeContext(hctx); err != nil {
		res.Detail = "tls: " + err.Error()
		res.Latency = time.Since(start)
		return res
	}
	tc.Close()
	res.OK = true
	res.Latency = time.Since(start)
	return res
}

// dialWithContext respects ctx for both the system resolver and a custom
// dialer (which may not take a context itself, e.g. the custom-DNS dialer).
func dialWithContext(ctx context.Context, dialer dialFunc, host, port string) (net.Conn, error) {
	if dialer == nil {
		d := net.Dialer{Timeout: dialTimeout}
		return d.DialContext(ctx, "tcp", net.JoinHostPort(host, port))
	}
	type result struct {
		c   net.Conn
		err error
	}
	ch := make(chan result, 1)
	go func() {
		c, err := dialer(host, port)
		ch <- result{c, err}
	}()
	select {
	case <-ctx.Done():
		go func() {
			if r := <-ch; r.c != nil {
				r.c.Close()
			}
		}()
		return nil, ctx.Err()
	case r := <-ch:
		return r.c, r.err
	}
}

// autoSelectProvider probes all providers concurrently and returns the fastest
// working one. It returns as soon as the current best cannot be beaten: every
// provider started together, so any still-pending probe already has a latency
// above the elapsed time. Results holds the probes that finished.
func autoSelectProvider(ctx context.Context, provs map[string]provider, order []string, dialer dialFunc, timeout time.Duration) (string, checkResult, map[string]checkResult, bool) {
	type item struct {
		name string
		res  checkResult
	}
	runCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	ch := make(chan item, len(order))
	n := 0
	for _, name := range order {
		p := provs[name]
		if p == nil {
			continue
		}
		n++
		go func(name string, p provider) {
			pctx := runCtx
			var pcancel context.CancelFunc
			if timeout > 0 {
				pctx, pcancel = context.WithTimeout(runCtx, timeout)
			}
			res := checkProviderWithDialer(pctx, p, dialer)
			if pcancel != nil {
				pcancel()
			}
			res.Provider = name
			ch <- item{name, res}
		}(name, p)
	}
	start := time.Now()
	results := make(map[string]checkResult, n)
	var best checkResult
	bestName := ""
	found := false
	process := func(it item) {
		results[it.name] = it.res
		if it.res.OK && (!found || it.res.Latency < best.Latency) {
			best, bestName, found = it.res, it.name, true
		}
	}
	for range n {
		select {
		case it := <-ch:
			process(it)
			// drain anything already finished so a queued faster result wins
			for {
				select {
				case it := <-ch:
					process(it)
				default:
					goto drained
				}
			}
		drained:
			if found && best.Latency <= time.Since(start) {
				return bestName, best, results, true
			}
		case <-ctx.Done():
			return bestName, best, results, found
		}
	}
	return bestName, best, results, found
}

// probeProviders probes every provider concurrently and returns results keyed
// by provider name. timeout > 0 bounds each provider; 0 uses checkTimeout.
func probeProviders(ctx context.Context, provs map[string]provider, order []string, dialer dialFunc, timeout time.Duration) map[string]checkResult {
	type item struct {
		name string
		res  checkResult
	}
	ch := make(chan item, len(order))
	n := 0
	for _, name := range order {
		p := provs[name]
		if p == nil {
			continue
		}
		n++
		go func(name string, p provider) {
			pctx := ctx
			var cancel context.CancelFunc
			if timeout > 0 {
				pctx, cancel = context.WithTimeout(ctx, timeout)
			}
			res := checkProviderWithDialer(pctx, p, dialer)
			if cancel != nil {
				cancel()
			}
			res.Provider = name
			ch <- item{name, res}
		}(name, p)
	}
	byName := make(map[string]checkResult, n)
	for range n {
		select {
		case r := <-ch:
			byName[r.name] = r.res
		case <-ctx.Done():
			return byName
		}
	}
	return byName
}

// pickBestProvider returns the fastest working provider from a probe map.
// Ties keep the order in order.
func pickBestProvider(results map[string]checkResult, order []string) (string, checkResult, bool) {
	var bestName string
	var best checkResult
	found := false
	for _, name := range order {
		r, ok := results[name]
		if !ok || !r.OK {
			continue
		}
		if !found || r.Latency < best.Latency {
			bestName, best, found = name, r, true
		}
	}
	return bestName, best, found
}

// runChecks probes every provider concurrently and prints a status table.
// It returns true when at least one provider works.
func runChecks(ctx context.Context, provs map[string]provider, order []string) bool {
	return runChecksDialer(ctx, provs, order, nil)
}

func runChecksDialer(ctx context.Context, provs map[string]provider, order []string, dialer dialFunc) bool {
	byName := probeProviders(ctx, provs, order, dialer, 0)
	fmt.Printf("%-12s %-8s %-6s %-8s %s\n", "PROVIDER", "REGION", "RESULT", "LATENCY", "DETAIL")
	okCount := 0
	for _, name := range order {
		if provs[name] == nil {
			continue
		}
		r, got := byName[name]
		status, lat := "FAIL", ""
		switch {
		case !got:
			r.Detail = "canceled"
		case r.OK:
			status = "OK"
			okCount++
		}
		if r.Latency > 0 {
			lat = r.Latency.Round(10 * time.Millisecond).String()
		}
		fmt.Printf("%-12s %-8s %-6s %-8s %s\n", name, r.Region, status, lat, r.Detail)
	}
	return okCount > 0
}
