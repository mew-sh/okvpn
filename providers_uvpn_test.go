package main

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestUVPNProviderFlow(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/v2/user/create", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			t.Fatalf("create method = %s", r.Method)
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"type":"success","data":{"id":42,"device_token":"UVPNv3-dev","auth_token":"auth123"}}`))
	})
	mux.HandleFunc("/v2/servers/ping", func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "auth123" {
			t.Fatalf("ping auth = %q", r.Header.Get("Authorization"))
		}
		var body map[string]string
		_ = json.NewDecoder(r.Body).Decode(&body)
		if body["device_token"] != "UVPNv3-dev" {
			t.Fatalf("ping device_token = %q", body["device_token"])
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"locations":[
			{"ip":"1.1.1.1","country_code":"NL","country_name":"Netherlands","region":"NL-Amsterdam","original_region":"Amsterdam","mode":"common","lock":true},
			{"ip":"2.2.2.2","country_code":"DE","country_name":"Germany","region":"DE-Saarbrücken","original_region":"Saarbrücken","mode":"common","lock":false},
			{"ip":"3.3.3.3","country_code":"US","country_name":"United States","region":"US-Netflix","original_region":"Netflix","mode":"streaming","lock":false}
		]}`))
	})
	mux.HandleFunc("/v2/servers/pac", func(w http.ResponseWriter, r *http.Request) {
		var body map[string]string
		_ = json.NewDecoder(r.Body).Decode(&body)
		if body["country"] != "DE-Saarbrücken" {
			t.Fatalf("pac country = %q", body["country"])
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"type":"success","data":{"server":{"ip":"2.2.2.2","path":"de101.uvpn.me","port":"443","schema":"HTTPS"},"server_token":"stoken"}}`))
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	p := &uvpnProvider{baseURL: srv.URL}
	regs, err := p.Regions(context.Background())
	if err != nil {
		t.Fatalf("Regions: %v", err)
	}
	if len(regs) != 1 || regs[0].ID != "DE-Saarbrücken" || regs[0].Country != "DE" {
		t.Fatalf("regions = %+v", regs)
	}
	servers, err := p.Servers(context.Background(), regs[0].ID)
	if err != nil {
		t.Fatalf("Servers: %v", err)
	}
	if len(servers) != 1 {
		t.Fatalf("servers = %+v", servers)
	}
	s := servers[0]
	if s.Protocol != "https" || s.Port != 443 || s.Addr[0] != "de101.uvpn.me" || s.Username != "UVPNv3-dev&42" || s.Password != "stoken" {
		t.Fatalf("unexpected server: %+v", s)
	}
	if _, err := p.Servers(context.Background(), "NL-Amsterdam"); err == nil {
		t.Fatal("expected error for locked region")
	}
}
