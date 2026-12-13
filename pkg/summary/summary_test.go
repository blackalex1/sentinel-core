package summary

import (
	"encoding/json"
	"testing"
)

func TestSummarizeXrayConfig(t *testing.T) {
	raw := []byte(`{
		"log": {"loglevel": "warn", "access": "", "error": "/var/log/xray/error.log"},
		"dns": {"servers": [{"address": "1.1.1.1", "domains": ["geosite:geolocation-!cn"]}], "queryStrategy": "UseIPv4"},
		"api": {"services": ["HandlerService", "StatsService"]},
		"stats": {},
		"inbounds": [
			{
				"listen": "0.0.0.0",
				"port": 443,
				"protocol": "vless",
				"tag": "vless-in",
				"settings": {
					"clients": [{"email": "u1@test", "id": "uuid-1", "flow": "xtls-rprx-vision"}],
					"fallbacks": [{"dest": 8080}]
				},
				"streamSettings": {
					"network": "tcp",
					"security": "reality",
					"realitySettings": {"dest": "google.com:443", "serverNames": ["google.com"], "shortIds": ["a1b2"]}
				},
				"sniffing": {"enabled": true, "destOverride": ["http", "tls"]}
			},
			{"port": 10085, "protocol": "dokodemo-door", "tag": "api", "settings": {}}
		],
		"outbounds": [
			{"protocol": "freedom", "tag": "direct"},
			{"protocol": "blackhole", "tag": "blocked"}
		],
		"routing": {
			"domainStrategy": "AsIs",
			"rules": [
				{"inboundTag": ["vless-in"], "domain": ["geosite:cn"], "outboundTag": "blocked"},
				{"outboundTag": "direct"}
			]
		}
	}`)
	cfg, err := DecodeJSONMap(raw)
	if err != nil {
		t.Fatalf("DecodeJSONMap error: %v", err)
	}
	res, err := SummarizeCoreConfig("xray", cfg, nil)
	if err != nil {
		t.Fatalf("SummarizeCoreConfig error: %v", err)
	}
	if res.Core != "xray" {
		t.Fatalf("expected core=xray, got %s", res.Core)
	}
	if len(res.Logging.Controls) != 3 {
		t.Fatalf("expected 3 log controls, got %d", len(res.Logging.Controls))
	}
	if res.Logging.Controls[0].Value != "warning" {
		t.Fatalf("expected normalized loglevel warning, got %s", res.Logging.Controls[0].Value)
	}
	if res.Logging.Controls[1].Value != "console" {
		t.Fatalf("expected blank access normalized to console, got %s", res.Logging.Controls[1].Value)
	}
	if len(res.SystemCards) != 2 || res.SystemCards[1].JSONTarget != nil {
		t.Fatalf("unexpected xray system cards: %+v", res.SystemCards)
	}
	if len(res.Inbounds.Items) != 2 || res.Inbounds.Items[1].UsersNoteI18n != "config_grpc_api" {
		t.Fatalf("unexpected xray inbounds: %+v", res.Inbounds.Items)
	}
	if res.Outbounds.Items[0].Details[0].I18n != "xray_outbound_direct" || res.Outbounds.Items[1].Badge != "blocked" {
		t.Fatalf("unexpected xray outbounds: %+v", res.Outbounds.Items)
	}
	if len(res.Routing.Rules) != 2 || res.Routing.Rules[1].Conditions[0].Value != "Любой трафик" {
		t.Fatalf("unexpected xray routing rules: %+v", res.Routing.Rules)
	}
}

func TestSummarizeSingboxConfig(t *testing.T) {
	raw := []byte(`{
		"log": {"level": "warning", "timestamp": true},
		"dns": {"servers": [{"tag": "cf", "type": "https", "server": "1.1.1.1"}], "final": "cf"},
		"experimental": {"clash_api": {"external_controller": "127.0.0.1:9090"}, "cache_file": {"enabled": true}},
		"inbounds": [
			{
				"type": "hysteria2",
				"tag": "hy2-in",
				"listen": "::",
				"listen_port": 8443,
				"up_mbps": 100,
				"down_mbps": 200,
				"obfs": {"type": "salamander"},
				"masquerade": {"type": "proxy", "url": "https://example.com"},
				"tls": {"enabled": true, "server_name": "hy.example.com", "alpn": ["h3"]},
				"users": [{"name": "hy@u", "password": "secret"}]
			}
		],
		"outbounds": [{"type": "direct", "tag": "direct"}],
		"endpoints": [{"type": "wireguard", "tag": "warp-ep", "address": ["172.16.0.2/32"], "peers": [{"address": "162.159.192.1"}]}],
		"route": {"final": "direct", "default_domain_resolver": "cf", "rules": [{"ip_is_private": true, "outbound": "direct"}]}
	}`)
	cfg, err := DecodeJSONMap(raw)
	if err != nil {
		t.Fatalf("DecodeJSONMap error: %v", err)
	}
	res, err := SummarizeCoreConfig("sing-box", cfg, nil)
	if err != nil {
		t.Fatalf("SummarizeCoreConfig error: %v", err)
	}
	if res.Core != "singbox" {
		t.Fatalf("expected core=singbox, got %s", res.Core)
	}
	if res.Logging.Controls[0].Value != "warn" {
		t.Fatalf("expected warning normalized to warn, got %s", res.Logging.Controls[0].Value)
	}
	if len(res.Outbounds.Items) != 2 || res.Outbounds.Items[1].Index != -1 || res.Outbounds.Items[1].Badge != "warp" {
		t.Fatalf("expected endpoint item at index -1 with warp badge, got %+v", res.Outbounds.Items)
	}
	if res.Routing.Rules[0].Conditions[0].Value != "Private / LAN" {
		t.Fatalf("expected Private / LAN condition, got %+v", res.Routing.Rules)
	}
}

func TestSummarizeHysteriaConfig(t *testing.T) {
	raw := []byte(`{
		"listen": ":443",
		"obfs": {"type": "salamander", "salamander": {"password": "pw"}},
		"tls": {"cert": "/etc/hy/c.crt", "key": "/etc/hy/k.key", "sni": "hy2.example.com"},
		"masquerade": {"type": "string", "string": {"statusCode": 404, "content": "Not Found"}},
		"quic": {"initStreamReceiveWindow": 8388608},
		"auth": {"type": "http", "http": {"url": "http://127.0.0.1:2053/api/hysteria/auth"}},
		"resolver": {"type": "https", "https": {"addr": "8.8.8.8:443", "sni": "dns.google", "timeout": "4s"}},
		"outbounds": [{"name": "xray-routing", "type": "socks5", "socks5": {"addr": "127.0.0.1:20001"}}],
		"acl": {"inline": ["reject(geoip:cn)"]}
	}`)
	cfg, err := DecodeJSONMap(raw)
	if err != nil {
		t.Fatalf("DecodeJSONMap error: %v", err)
	}
	clients := []map[string]any{{"email": "hy@test", "client_uuid_or_pwd": "pass123"}}
	res, err := SummarizeCoreConfig("hysteria2", cfg, clients)
	if err != nil {
		t.Fatalf("SummarizeCoreConfig error: %v", err)
	}
	if res.Core != "hysteria" || res.Inbounds.Visible || !res.AuthUsers.Visible {
		t.Fatalf("unexpected hysteria flags: %+v", res)
	}
	if len(res.AuthUsers.Items) != 1 || res.AuthUsers.Items[0].Secret != "pass123" {
		t.Fatalf("unexpected auth users: %+v", res.AuthUsers.Items)
	}
	encoded, err := json.Marshal(res)
	if err != nil {
		t.Fatalf("marshal error: %v", err)
	}
	if len(encoded) == 0 {
		t.Fatal("empty marshaled JSON")
	}
}
