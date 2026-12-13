package inbounds

import (
	"fmt"
	"strconv"
	"strings"

	"github.com/blackalex1/sentinel-core/pkg/ast"
	"github.com/blackalex1/sentinel-core/pkg/compiler/singbox/common"
)

func hydrateSingboxHysteriaSpec(sb *ast.ServerInboundSpec) ast.ServerInboundSpec {
	out := *sb
	if sb.StreamSettings == nil {
		return out
	}
	hy, ok := sb.StreamSettings["hysteria"].(map[string]interface{})
	if !ok {
		return out
	}
	if out.SNI == "" {
		if v, ok := hy["sni"].(string); ok && strings.TrimSpace(v) != "" {
			out.SNI = strings.TrimSpace(v)
		}
	}
	if out.CertPath == "" {
		if v, ok := hy["certPath"].(string); ok && strings.TrimSpace(v) != "" {
			out.CertPath = strings.TrimSpace(v)
		}
	}
	if out.KeyPath == "" {
		if v, ok := hy["keyPath"].(string); ok && strings.TrimSpace(v) != "" {
			out.KeyPath = strings.TrimSpace(v)
		}
	}
	if !out.IgnoreClientBandwidth {
		if b, ok := hy["ignoreClientBandwidth"].(bool); ok {
			out.IgnoreClientBandwidth = b
		}
	}
	if out.ObfsType == "" {
		if v, ok := hy["obfsType"].(string); ok && strings.TrimSpace(v) != "" {
			out.ObfsType = strings.TrimSpace(v)
		}
	}
	if out.ObfsPassword == "" {
		if v, ok := hy["obfsPassword"].(string); ok && strings.TrimSpace(v) != "" {
			out.ObfsPassword = strings.TrimSpace(v)
		}
	}
	if out.BandwidthUp == "" {
		if s := fmtBandwidthField(hy["upMbps"]); s != "" {
			out.BandwidthUp = s
		}
	}
	if out.BandwidthDown == "" {
		if s := fmtBandwidthField(hy["downMbps"]); s != "" {
			out.BandwidthDown = s
		}
	}
	if out.MasqType == "" {
		if v, ok := hy["masqType"].(string); ok && strings.TrimSpace(v) != "" {
			out.MasqType = strings.TrimSpace(v)
		}
	}
	if out.MasqValue == "" {
		if v, ok := hy["masqValue"].(string); ok && strings.TrimSpace(v) != "" {
			out.MasqValue = strings.TrimSpace(v)
		}
	}
	if out.MasqStatusCode == 0 {
		switch sc := hy["masqStatusCode"].(type) {
		case float64:
			out.MasqStatusCode = int(sc)
		case int:
			out.MasqStatusCode = sc
		case string:
			if n, err := strconv.Atoi(strings.TrimSpace(sc)); err == nil {
				out.MasqStatusCode = n
			}
		}
	}
	return out
}

func fmtBandwidthField(raw interface{}) string {
	switch v := raw.(type) {
	case float64:
		if int(v) > 0 {
			return fmt.Sprintf("%d", int(v))
		}
	case int:
		if v > 0 {
			return fmt.Sprintf("%d", v)
		}
	case string:
		return strings.TrimSpace(v)
	}
	return ""
}

func buildHysteria2InboundStrict(sbRaw *ast.ServerInboundSpec, strict bool) (map[string]interface{}, map[string]interface{}, error) {
	sbCopy := hydrateSingboxHysteriaSpec(sbRaw)
	sb := &sbCopy

	listenAddr := inboundListenAddr(sb)

	inbound := map[string]interface{}{
		"type":        "hysteria2",
		"tag":         sb.Tag,
		"listen":      listenAddr,
		"listen_port": sb.Port,
	}

	// 1. Users
	if len(sb.Clients) > 0 {
		users := make([]map[string]interface{}, 0, len(sb.Clients))
		for _, c := range sb.Clients {
			pwd := c.Password
			if pwd == "" {
				pwd = c.UUID
			}
			if pwd == "" {
				pwd = c.ID
			}
			userMap := map[string]interface{}{
				"name":     c.Email,
				"password": pwd,
			}
			users = append(users, userMap)
		}
		inbound["users"] = users
	}

	// 2. Bandwidth
	if sb.IgnoreClientBandwidth {
		inbound["ignore_client_bandwidth"] = true
	}
	if sb.BandwidthUp != "" {
		if up := common.ParseBandwidth(sb.BandwidthUp); up > 0 {
			inbound["up_mbps"] = up
		}
	}
	if sb.BandwidthDown != "" {
		if down := common.ParseBandwidth(sb.BandwidthDown); down > 0 {
			inbound["down_mbps"] = down
		}
	}

	// 3. Obfuscation (Salamander / Gecko)
	obfsType := strings.ToLower(strings.TrimSpace(sb.ObfsType))
	if sb.ObfsPassword != "" && obfsType != "none" {
		if obfsType == "" {
			obfsType = "salamander"
		} else {
			obfsType = strings.TrimSpace(sb.ObfsType)
		}
		inbound["obfs"] = map[string]interface{}{
			"type":     obfsType,
			"password": sb.ObfsPassword,
		}
	}

	// 4. Masquerade
	masqType := strings.ToLower(strings.TrimSpace(sb.MasqType))
	if masqType != "" && masqType != "none" && masqType != "off" {
		masqMap := map[string]interface{}{}
		switch masqType {
		case "file":
			if sb.MasqValue != "" {
				masqMap["type"] = "file"
				masqMap["directory"] = sb.MasqValue
			}
		case "proxy":
			if sb.MasqValue != "" {
				urlVal := strings.TrimSpace(sb.MasqValue)
				if urlVal != "" && !strings.HasPrefix(urlVal, "http://") && !strings.HasPrefix(urlVal, "https://") {
					urlVal = "https://" + urlVal
				}
				masqMap["type"] = "proxy"
				masqMap["url"] = urlVal
			}
		case "string", "status", "drop":
			statusCode := sb.MasqStatusCode
			if statusCode <= 0 {
				if n, err := strconv.Atoi(strings.TrimSpace(sb.MasqValue)); err == nil && n > 0 {
					statusCode = n
				} else {
					statusCode = 404
				}
			}
			content := sb.MasqValue
			if content == "" || (masqType == "status" && strconv.Itoa(statusCode) == strings.TrimSpace(content)) {
				content = "Not Found"
			}
			masqMap["type"] = "string"
			masqMap["status_code"] = statusCode
			masqMap["content"] = content
		}
		if len(masqMap) > 0 {
			inbound["masquerade"] = masqMap
		}
	}

	if hy := func() map[string]interface{} {
		if sb.StreamSettings != nil {
			return common.ParseMapOrJSON(sb.StreamSettings["hysteria"])
		}
		return nil
	}(); len(hy) > 0 {
		applyQUICTimeoutsAndWindows(inbound, sb, hy, common.ParseMapOrJSON(hy["quic"]))
		if bp := common.FirstMapStr(hy, "bbrProfile", "bbr_profile"); bp != "" {
			inbound["bbr_profile"] = bp
		}
		if bd, ok := common.ParseBoolValue(common.FirstMapVal(hy, "brutalDebug", "brutal_debug")); ok && bd {
			inbound["brutal_debug"] = true
		}
		if realm := common.ParseMapOrJSON(hy["realm"]); len(realm) > 0 {
			inbound["realm"] = realm
		}
	} else {
		applyQUICTimeoutsAndWindows(inbound, sb)
	}

	// 5. TLS (Hysteria 2 always requires TLS in sing-box)
	tlsMap, acmeProv, err := buildTLSFull(sb, true, strict)
	if err != nil {
		return nil, nil, err
	}
	if tlsMap != nil {
		inbound["tls"] = tlsMap
	}

	// 6. Common options
	applyCommonOptions(inbound, sb)

	return inbound, acmeProv, nil
}
