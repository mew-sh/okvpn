package main

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestUrbanTokenPersistenceAnd401ReRegister(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "cfg.json")
	if err := os.WriteFile(cfgPath, []byte(`{"listen":"127.0.0.1:1","provider":"urban","region":"us"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	var mu sync.Mutex
	regs, secs := 0, 0
	var auths []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-Client-App") != "URBAN_VPN_BROWSER_EXTENSION" ||
			r.Header.Get("Pragma") != "no-cache" ||
			r.Header.Get("Cache-Control") != "no-cache" ||
			r.Header.Get("Accept") != "application/json" ||
			r.Header.Get("Content-Type") != "application/json" {
			t.Errorf("extension headers missing on %s: %v", r.URL.Path, r.Header)
		}
		mu.Lock()
		defer mu.Unlock()
		switch r.URL.Path {
		case "/registrations/clientApps/URBAN_VPN_BROWSER_EXTENSION/users/anonymous":
			if got := r.Header.Get("Authorization"); got != "" {
				t.Errorf("register Authorization = %q, want empty", got)
			}
			regs++
			fmt.Fprintf(w, `{"value":"anon%d"}`, regs)
		case "/security/tokens/accs":
			secs++
			auth := r.Header.Get("Authorization")
			auths = append(auths, auth)
			if secs == 1 {
				http.Error(w, "expired", http.StatusUnauthorized)
				return
			}
			fmt.Fprint(w, `{"value":"sec"}`)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	p := newUrbanProvider(nil)
	p.proURL, p.statsURL = srv.URL, srv.URL
	p.backoffBase = time.Millisecond
	p.setStateSaver(func(st urbanState) {
		if err := updateConfigFields(cfgPath, map[string]any{"urban": st}); err != nil {
			t.Errorf("save state: %v", err)
		}
	})
	sec, err := p.ensureSec(context.Background())
	if err != nil || sec != "sec" {
		t.Fatalf("ensureSec = %q, %v", sec, err)
	}
	if regs != 2 || secs != 2 {
		t.Fatalf("regs=%d secs=%d, want 2/2", regs, secs)
	}
	if len(auths) != 2 || auths[0] != "Bearer anon1" || auths[1] != "Bearer anon2" {
		t.Fatalf("security auth headers = %v", auths)
	}
	cfg, _, err := loadConfig(cfgPath, dir)
	if err != nil {
		t.Fatalf("loadConfig: %v", err)
	}
	if cfg.Provider != "urban" || cfg.Region != "us" {
		t.Fatalf("other config fields changed: provider=%q region=%q", cfg.Provider, cfg.Region)
	}
	if cfg.Urban == nil || cfg.Urban.Anon != "anon2" || cfg.Urban.Sec != "sec" {
		t.Fatalf("persisted urban state = %+v", cfg.Urban)
	}

	// A new process reuses the persisted tokens without any network call.
	p2 := newUrbanProvider(nil)
	p2.proURL, p2.statsURL = srv.URL, srv.URL
	p2.loadState(cfg.Urban)
	sec, err = p2.ensureSec(context.Background())
	if err != nil || sec != "sec" {
		t.Fatalf("persisted ensureSec = %q, %v", sec, err)
	}
	if regs != 2 || secs != 2 {
		t.Fatalf("persisted token caused network calls: regs=%d secs=%d", regs, secs)
	}
}

func TestUrban429BackoffAndPersistedCooldown(t *testing.T) {
	var mu sync.Mutex
	hits := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		hits++
		mu.Unlock()
		http.Error(w, "slow down", http.StatusTooManyRequests)
	}))
	defer srv.Close()

	p := newUrbanProvider(nil)
	p.proURL, p.statsURL = srv.URL, srv.URL
	p.backoffBase = time.Millisecond
	p.backoffMax = 2 * time.Millisecond
	p.maxAttempts = 3
	p.cooldownWait = 80 * time.Millisecond
	var saved urbanState
	var savedMu sync.Mutex
	p.setStateSaver(func(st urbanState) {
		savedMu.Lock()
		saved = st
		savedMu.Unlock()
	})
	start := time.Now()
	if _, err := p.ensureSec(context.Background()); err == nil || !strings.Contains(err.Error(), "rate limited") {
		t.Fatalf("ensureSec err = %v, want rate limited", err)
	}
	if elapsed := time.Since(start); elapsed < 2*time.Millisecond {
		t.Fatalf("backoff returned too fast: %s", elapsed)
	}
	mu.Lock()
	got := hits
	mu.Unlock()
	if got != 3 {
		t.Fatalf("hits = %d, want 3 attempts", got)
	}
	savedMu.Lock()
	state := saved
	savedMu.Unlock()
	if state.BlockedUntil <= time.Now().UnixMilli() {
		t.Fatalf("cooldown not persisted in future: %+v", state)
	}

	// Same process: next call fails fast without hitting the API.
	if _, err := p.ensureSec(context.Background()); err == nil || !strings.Contains(err.Error(), "rate limited") {
		t.Fatalf("cooldown ensureSec err = %v", err)
	}
	mu.Lock()
	got = hits
	mu.Unlock()
	if got != 3 {
		t.Fatalf("hits during cooldown = %d, want 3", got)
	}

	// Fresh process loading persisted state also respects the cooldown.
	p2 := newUrbanProvider(nil)
	p2.proURL, p2.statsURL = srv.URL, srv.URL
	p2.loadState(&state)
	if _, err := p2.ensureSec(context.Background()); err == nil || !strings.Contains(err.Error(), "rate limited") {
		t.Fatalf("persisted cooldown err = %v", err)
	}
	mu.Lock()
	got = hits
	mu.Unlock()
	if got != 3 {
		t.Fatalf("persisted cooldown hit API: hits=%d", got)
	}
}

func TestRetryAfterDelay(t *testing.T) {
	if got := retryAfterDelay(http.Header{"Retry-After": []string{"7"}}); got != 7*time.Second {
		t.Fatalf("numeric Retry-After = %s, want 7s", got)
	}
	date := time.Now().Add(3 * time.Second).UTC().Format(http.TimeFormat)
	if got := retryAfterDelay(http.Header{"Retry-After": []string{date}}); got <= 0 || got > 4*time.Second {
		t.Fatalf("date Retry-After = %s, want ~3s", got)
	}
	if got := retryAfterDelay(nil); got != 0 {
		t.Fatalf("nil header delay = %s, want 0", got)
	}
}
