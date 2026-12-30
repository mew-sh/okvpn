package main

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestTurboProviderDynamicAPI(t *testing.T) {
	var gotBody string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.Header.Get("X-App-Type") != "302" {
			http.Error(w, "bad request", http.StatusBadRequest)
			return
		}
		gotBody = readAllString(t, r)
		w.Header().Set("Content-Type", "application/json")
		w.Write([]byte(`{"servers":[{"host_ip":"1.2.3.4","country":"GB","city":"London","service_config":{"ports":[443],"hostnames":["a.acsnet.co"]}}],"ext":[{"servers":[{"host_ip":"5.6.7.8","country":"SG","city":"Singapore","service_config":{"ports":[443],"hostnames":["b.acsnet.co"]}}]}]}`))
	}))
	defer srv.Close()

	p := &turboProvider{dynamic: true, apiURL: srv.URL, client: srv.Client()}
	ctx := context.Background()
	regs, err := p.Regions(ctx)
	if err != nil {
		t.Fatalf("Regions: %v", err)
	}
	if len(regs) != 2 || regs[0].ID != "gb" || regs[1].ID != "sg" {
		t.Fatalf("regions = %+v, want gb,sg", regs)
	}
	srvs, err := p.Servers(ctx, "gb")
	if err != nil {
		t.Fatalf("Servers: %v", err)
	}
	if len(srvs) != 1 || srvs[0].Addr[0] != "a.acsnet.co" || !srvs[0].Insecure || srvs[0].Protocol != "https" {
		t.Fatalf("unexpected turbo server: %+v", srvs)
	}
	if srvs[0].Username != turboAppUser || srvs[0].Password != turboAppPass {
		t.Fatalf("unexpected turbo credentials: %+v", srvs[0])
	}
	if !strings.Contains(gotBody, `"country":"US"`) {
		t.Fatalf("unexpected request body: %q", gotBody)
	}
}

func readAllString(t *testing.T, r *http.Request) string {
	t.Helper()
	b := make([]byte, 2048)
	n, _ := r.Body.Read(b)
	return string(b[:n])
}
