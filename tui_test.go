package main

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

// applyRegion with the same onSwap->logf hook runTUI installs must not deadlock:
// swap() invokes onSwap which calls st.logf() which locks st.mu.
func TestApplyRegionWithOnSwapNoDeadlock(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/v3/launch/":
			w.Write([]byte(`{"access":"tok"}`))
		case "/v3/location/extension/":
			w.Write([]byte(`{"locations":[{"id":"2.1","name":"Paris","region":"fr-prs","countryCode":"FR","type":0,"proxyType":0},{"id":"2.10","name":"Singapore","region":"sg","countryCode":"SG","type":0,"proxyType":0},{"id":"2.24","name":"Amsterdam","region":"nl","countryCode":"NL","type":0,"proxyType":0}]}`))
		case "/v3/server/list/":
			w.Write([]byte(`[{"username":"u","password":"p","region":"sg","regionName":"Singapore","protocol":"https","port":443,"rpz_port":0,"addresses":["a.example"]}]`))
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	api := newAPIClient()
	api.baseURL = srv.URL
	api.udid = "test-udid-1234567890"

	up := &upstream{}
	st := &tuiState{up: up, listen: "127.0.0.1:10789", region: "nl", provider: "veepn",
		providers: map[string]provider{"veepn": &veepnProvider{api: api}}}
	up.onSwap = func(n int) { st.logf("upstream servers swapped (%d)", n) }

	done := make(chan error, 1)
	go func() { done <- st.applyRegion(context.Background(), "sg") }()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("applyRegion: %v", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("applyRegion deadlocked (swap -> onSwap -> logf -> st.mu)")
	}

	st.mu.Lock()
	region := st.region
	st.mu.Unlock()
	if region != "sg" {
		t.Fatalf("region = %q, want sg", region)
	}
	if up.count() != 1 {
		t.Fatalf("upstream servers = %d, want 1", up.count())
	}

	// a second switch must work too
	done2 := make(chan error, 1)
	go func() { done2 <- st.applyRegion(context.Background(), "nl") }()
	select {
	case err := <-done2:
		if err != nil {
			t.Fatalf("second applyRegion: %v", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("second applyRegion deadlocked")
	}
}
