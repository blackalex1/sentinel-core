package supervisor

import (
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestController_ClashSecret_Auth(t *testing.T) {
	const expectedSecret = "super-secret-token"
	const testUser = "clash-auth-alice@example.com"

	var unauthCount int32
	var deleteCount int32
	var delayCount int32
	var selectCount int32

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer "+expectedSecret {
			atomic.AddInt32(&unauthCount, 1)
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}

		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/connections":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"downloadTotal": 456,
				"uploadTotal":   123,
				"connections": []map[string]any{
					{
						"id":       "conn-auth-1",
						"upload":   123,
						"download": 456,
						"metadata": map[string]any{
							"user": testUser,
						},
					},
				},
			})
		case r.Method == http.MethodDelete && r.URL.Path == "/connections/conn-auth-1":
			atomic.AddInt32(&deleteCount, 1)
			w.WriteHeader(http.StatusNoContent)
		case r.Method == http.MethodGet && r.URL.Path == "/proxies":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"proxies": map[string]any{
					"Failover": map[string]any{
						"type": "Selector",
						"name": "Failover",
						"now":  "node-a",
					},
				},
			})
		case r.Method == http.MethodGet && strings.HasPrefix(r.URL.Path, "/proxies/") && strings.HasSuffix(r.URL.Path, "/delay"):
			atomic.AddInt32(&delayCount, 1)
			_ = json.NewEncoder(w).Encode(map[string]any{"delay": 25})
		case r.Method == http.MethodPut && r.URL.Path == "/proxies/Failover":
			atomic.AddInt32(&selectCount, 1)
			w.WriteHeader(http.StatusNoContent)
		default:
			http.NotFound(w, r)
		}
	}))
	defer server.Close()

	addr := server.Listener.Addr().String()

	// Unauthenticated calls must be rejected.
	if CheckSingBoxStatusWithSecret(addr, "") {
		t.Fatalf("expected CheckSingBoxStatusWithSecret without secret to return false")
	}
	if err := CloseSingBoxConnectionsWithSecret(addr, "", testUser); err == nil {
		t.Fatalf("expected CloseSingBoxConnectionsWithSecret without secret to fail")
	}
	if trafficUnauth, _ := FetchSingBoxTrafficWithSecret(addr, ""); trafficUnauth[testUser].DownBytes != 0 || trafficUnauth[testUser].UpBytes != 0 {
		t.Fatalf("expected zero traffic for %s without secret, got %+v", testUser, trafficUnauth[testUser])
	}
	if atomic.LoadInt32(&unauthCount) < 3 {
		t.Fatalf("expected >= 3 unauthenticated 401 calls, got %d", atomic.LoadInt32(&unauthCount))
	}

	ctrl := &Controller{
		startTime: time.Now(),
		logPaths:  make(map[string]string),
	}
	ctrl.Configure(SupervisorConfig{
		ClashAddr:   addr,
		ClashSecret: expectedSecret,
	})

	status := ctrl.GetStatus()
	if !status["sing-box"].Running {
		t.Fatalf("expected GetStatus sing-box Running=true with secret")
	}

	traffic, err := ctrl.GetUnifiedTraffic()
	if err != nil {
		t.Fatalf("GetUnifiedTraffic failed: %v", err)
	}
	if got := traffic[testUser]; got.UpBytes != 123 || got.DownBytes != 456 {
		t.Fatalf("unexpected traffic for %s: %+v", testUser, got)
	}

	rt := ctrl.GetRealtimeTraffic(addr)
	if rt.DownloadTotal != 456 || rt.UploadTotal != 123 || rt.Connections != 1 {
		t.Fatalf("unexpected GetRealtimeTraffic result: %+v", rt)
	}

	if err := ctrl.KickClient(testUser); err != nil {
		t.Fatalf("KickClient failed: %v", err)
	}
	if atomic.LoadInt32(&deleteCount) != 1 {
		t.Fatalf("expected authenticated DELETE /connections/conn-auth-1, got deleteCount=%d", atomic.LoadInt32(&deleteCount))
	}

	ctrl.ConfigureSingBoxFailover(addr, []SingBoxFailoverGroup{
		{
			Tag:           "Failover",
			Primary:       "node-a",
			Outbounds:     []string{"node-a", "node-b"},
			ProbeURL:      "http://cp.cloudflare.com/generate_204",
			ProbeInterval: 5,
		},
	})
	if err := ctrl.StepSingBoxFailover(); err != nil {
		t.Fatalf("StepSingBoxFailover failed: %v", err)
	}
	if atomic.LoadInt32(&delayCount) == 0 {
		t.Fatalf("expected authenticated /proxies/.../delay request from failover step")
	}
}

func TestController_ClashSecret_AutoReadFromConfig(t *testing.T) {
	const diskSecret = "disk-secret-123"
	var sawBearer int32

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer "+diskSecret {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		atomic.AddInt32(&sawBearer, 1)
		_ = json.NewEncoder(w).Encode(map[string]any{
			"connections": []any{},
			"proxies":     map[string]any{},
		})
	}))
	defer server.Close()

	addr := server.Listener.Addr().String()
	tmpDir := t.TempDir()
	cfgPath := filepath.Join(tmpDir, "singbox.json")
	cfgPayload := map[string]any{
		"experimental": map[string]any{
			"clash_api": map[string]any{
				"external_controller": addr,
				"secret":              diskSecret,
			},
		},
		"outbounds": []map[string]any{
			{
				"type":      "selector",
				"tag":       "Failover",
				"outbounds": []string{"node-a"},
			},
		},
	}
	raw, err := json.Marshal(cfgPayload)
	if err != nil {
		t.Fatalf("marshal config failed: %v", err)
	}
	if err := os.WriteFile(cfgPath, raw, 0600); err != nil {
		t.Fatalf("write singbox.json failed: %v", err)
	}

	// Ensure failover file loader reads secret directly even without Configure.
	ctrl := &Controller{
		startTime: time.Now(),
		logPaths:  make(map[string]string),
	}
	ctrl.ConfigureSingBoxFailoverFromFile(addr, cfgPath)
	if ctrl.getActiveClashSecret() != diskSecret {
		t.Fatalf("expected secret loaded from config file, got %q", ctrl.getActiveClashSecret())
	}

	// Also test SENTINEL_BIN_DIR fallback via readClashSettingsFromConfigs.
	t.Setenv("SENTINEL_BIN_DIR", tmpDir)
	ctrlAuto := &Controller{
		startTime: time.Now(),
		logPaths:  make(map[string]string),
	}
	gotAddr, gotSecret := ctrlAuto.getActiveClashAddrAndSecret()
	if gotAddr != addr || gotSecret != diskSecret {
		t.Fatalf("expected (%q, %q) from SENTINEL_BIN_DIR config, got (%q, %q)", addr, diskSecret, gotAddr, gotSecret)
	}
	if !CheckSingBoxStatusWithSecret(gotAddr, gotSecret) || atomic.LoadInt32(&sawBearer) == 0 {
		t.Fatalf("expected auto-discovered secret to authenticate Clash status probe")
	}
	if !ctrlAuto.GetStatus()["sing-box"].Running {
		t.Fatalf("expected GetStatus sing-box Running=true with auto-discovered Clash config")
	}
}

func TestQueryXrayStats_FastFailWhenClosed(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("failed to bind ephemeral port: %v", err)
	}
	addr := ln.Addr().String()
	_ = ln.Close()

	start := time.Now()
	res, err := QueryXrayStats(addr)
	elapsed := time.Since(start)

	if err == nil {
		t.Fatalf("expected error querying closed Xray stats address %s", addr)
	}
	if len(res) != 0 {
		t.Fatalf("expected empty stats map on closed port, got %d entries", len(res))
	}
	if elapsed > 500*time.Millisecond {
		t.Fatalf("QueryXrayStats took too long (%v) on unreachable port; TCP pre-check may be missing", elapsed)
	}
}

func TestCloseSingBoxConnectionsWithSecret_ResolvesUserFromSessionTracker(t *testing.T) {
	st := GetSessionTracker()
	st.ProcessLogLine("sing-box", `INFO[0001] [424242 0ms] inbound/vless[inbound-1]: inbound connection from 127.0.0.1:44123`)
	st.ProcessLogLine("sing-box", `INFO[0001] [424242 1ms] inbound/vless[inbound-1]: [kickme@sb.test] inbound connection to 93.184.216.34:443`)

	var deleted []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/connections" && r.Method == http.MethodGet {
			w.Header().Set("Content-Type", "application/json")
			// Real sing-box Clash /connections omits metadata.user; sourceIP + sourcePort identify the session.
			_ = json.NewEncoder(w).Encode(map[string]any{
				"connections": []map[string]any{
					{
						"id":       "conn-target",
						"download": 100,
						"upload":   50,
						"metadata": map[string]string{
							"sourceIP":   "127.0.0.1",
							"sourcePort": "44123",
							"type":       "vless/inbound-1",
						},
					},
					{
						"id":       "conn-other",
						"download": 10,
						"upload":   10,
						"metadata": map[string]string{
							"sourceIP":   "10.0.0.99",
							"sourcePort": "55000",
							"user":       "other@sb.test",
						},
					},
				},
			})
			return
		}
		if strings.HasPrefix(r.URL.Path, "/connections/") && r.Method == http.MethodDelete {
			deleted = append(deleted, strings.TrimPrefix(r.URL.Path, "/connections/"))
			w.WriteHeader(http.StatusNoContent)
			return
		}
		w.WriteHeader(http.StatusNotFound)
	}))
	defer srv.Close()

	err := CloseSingBoxConnectionsWithSecret(srv.Listener.Addr().String(), "", "kickme@sb.test")
	if err != nil {
		t.Fatalf("CloseSingBoxConnectionsWithSecret failed: %v", err)
	}
	if len(deleted) != 1 || deleted[0] != "conn-target" {
		t.Fatalf("expected only conn-target deleted via SessionTracker lookup, got: %v", deleted)
	}
}
