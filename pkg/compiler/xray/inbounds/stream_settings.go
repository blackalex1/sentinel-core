package inbounds

import (
	"fmt"
	"strings"

	"github.com/blackalex1/sentinel-core/pkg/ast"
	"github.com/blackalex1/sentinel-core/pkg/compiler/xray/common"
)

func normalizeFallbacks(raw interface{}) interface{} {
	normItem := func(fb map[string]interface{}) map[string]interface{} {
		cp := common.CloneMap(fb)
		if rawXver, ok := cp["xver"]; ok {
			cp["xver"] = common.ParseIntValue(rawXver)
		}
		return cp
	}
	switch fbs := raw.(type) {
	case []map[string]interface{}:
		out := make([]map[string]interface{}, 0, len(fbs))
		for _, fb := range fbs {
			if fb != nil {
				out = append(out, normItem(fb))
			}
		}
		return out
	case []interface{}:
		out := make([]map[string]interface{}, 0, len(fbs))
		for _, item := range fbs {
			if fb, ok := item.(map[string]interface{}); ok && fb != nil {
				out = append(out, normItem(fb))
			}
		}
		return out
	}
	return raw
}

func buildSniffing(sb *ast.ServerInboundSpec) map[string]interface{} {
	sniffing := map[string]interface{}{
		"enabled":      true,
		"destOverride": []string{"http", "tls", "quic"},
		"routeOnly":    false,
	}
	if len(sb.Sniffing) > 0 {
		sniffing = common.CloneMap(sb.Sniffing)
	}
	return sniffing
}

// buildStreamSettingsWithStrict constructs streamSettings for Xray inbounds without hardcoded fallback SNI.
func buildStreamSettingsWithStrict(sb *ast.ServerInboundSpec, strict bool) (map[string]interface{}, error) {
	proto := strings.ToLower(strings.TrimSpace(sb.Protocol))
	network := strings.ToLower(strings.TrimSpace(sb.Transport))
	if network == "" {
		if proto == ast.ProtoMasque {
			network = "masque"
		} else if proto == "hysteria" {
			network = "hysteria"
		} else {
			network = "tcp"
		}
	}

	streamSettings := map[string]interface{}{
		"network": network,
	}
	if len(sb.StreamSettings) > 0 {
		for k, v := range sb.StreamSettings {
			streamSettings[k] = v
		}
		if netVal, ok := streamSettings["network"].(string); !ok || netVal == "" {
			streamSettings["network"] = network
		} else {
			network = strings.ToLower(strings.TrimSpace(netVal))
		}
	}

	if network == "h2" {
		network = "xhttp"
		streamSettings["network"] = "xhttp"
	} else if network == "kcp" {
		network = "mkcp"
		streamSettings["network"] = "mkcp"
	}

	if len(sb.FinalMask) > 0 {
		if existingFM, ok := streamSettings["finalmask"].(map[string]interface{}); ok && len(existingFM) > 0 {
			mergedFM := common.CloneMap(existingFM)
			for k, v := range sb.FinalMask {
				if _, exists := mergedFM[k]; !exists {
					mergedFM[k] = v
				}
			}
			streamSettings["finalmask"] = mergedFM
		} else {
			streamSettings["finalmask"] = common.CloneMap(sb.FinalMask)
		}
	}

	// Normalize TCP HTTP request.path / headers.Host when comma-separated strings come from schema forms
	if tcpSet, ok := streamSettings["tcpSettings"].(map[string]interface{}); ok && tcpSet != nil {
		if hdr, ok := tcpSet["header"].(map[string]interface{}); ok && hdr != nil {
			if req, ok := hdr["request"].(map[string]interface{}); ok && req != nil {
				if rawPath, ok := req["path"].(string); ok {
					req["path"] = common.ToStringSlice(rawPath)
				}
				if hdrs, ok := req["headers"].(map[string]interface{}); ok && hdrs != nil {
					if rawHost, ok := hdrs["Host"].(string); ok {
						hosts := common.ToStringSlice(rawHost)
						if len(hosts) > 0 {
							hdrs["Host"] = hosts
						} else {
							delete(hdrs, "Host")
						}
					}
				}
			}
		}
	}

	// Normalize hysteriaSettings on Xray hysteria network
	if network == "hysteria" {
		hs, _ := streamSettings["hysteriaSettings"].(map[string]interface{})
		if hs == nil {
			hs = map[string]interface{}{}
		}
		if rawVer, ok := hs["version"]; !ok {
			hs["version"] = 2
		} else {
			v := common.ParseIntValue(rawVer)
			if v <= 0 {
				v = 2
			}
			hs["version"] = v
		}
		streamSettings["hysteriaSettings"] = hs
	}
	if grpcSet, ok := streamSettings["grpcSettings"].(map[string]interface{}); ok && grpcSet != nil {
		for _, k := range []string{"idle_timeout", "health_check_timeout", "initial_windows_size"} {
			if rawVal, exists := grpcSet[k]; exists {
				grpcSet[k] = common.ParseIntValue(rawVal)
			}
		}
	}
	if kcpSet, ok := streamSettings["kcpSettings"].(map[string]interface{}); ok && kcpSet != nil {
		for _, k := range []string{"mtu", "tti", "uplinkCapacity", "downlinkCapacity", "readBufferSize", "writeBufferSize"} {
			if rawVal, exists := kcpSet[k]; exists {
				kcpSet[k] = common.ParseIntValue(rawVal)
			}
		}
	}

	sec := strings.ToLower(strings.TrimSpace(sb.Security))
	if sVal, ok := streamSettings["security"].(string); ok && sVal != "" {
		sec = strings.ToLower(strings.TrimSpace(sVal))
	}

	if sec == ast.SecurityReality {
		streamSettings["security"] = "reality"
		rs := map[string]interface{}{}
		if rawRS, ok := streamSettings["realitySettings"].(map[string]interface{}); ok && rawRS != nil {
			rs = common.CloneMap(rawRS)
		}
		if _, ok := rs["show"]; !ok {
			rs["show"] = false
		}
		if rawXver, ok := rs["xver"]; !ok {
			rs["xver"] = 0
		} else {
			rs["xver"] = common.ParseIntValue(rawXver)
		}
		if rawMaxTD, ok := rs["maxTimeDiff"]; ok {
			rs["maxTimeDiff"] = common.ParseIntValue(rawMaxTD)
		}

		serverNames := common.ToStringSlice(rs["serverNames"])
		if len(serverNames) == 0 && strings.TrimSpace(sb.SNI) != "" {
			serverNames = common.ToStringSlice(sb.SNI)
		}
		if len(serverNames) == 0 {
			return nil, fmt.Errorf("inbound %q (REALITY): SNI (serverNames) is required", sb.Tag)
		}
		rs["serverNames"] = serverNames

		targetStr, _ := rs["target"].(string)
		destStr, _ := rs["dest"].(string)
		if strings.TrimSpace(targetStr) == "" && strings.TrimSpace(destStr) == "" {
			if strings.TrimSpace(sb.SNI) != "" {
				rs["dest"] = serverNames[0] + ":443"
			} else {
				return nil, fmt.Errorf("inbound %q (REALITY): dest / target address is required", sb.Tag)
			}
		}

		if pk, ok := rs["privateKey"].(string); !ok || strings.TrimSpace(pk) == "" {
			if strings.TrimSpace(sb.PrivateKey) != "" {
				rs["privateKey"] = sb.PrivateKey
			}
		}

		if rawShort, exists := rs["shortIds"]; exists {
			switch sv := rawShort.(type) {
			case string:
				if strings.TrimSpace(sv) == "" {
					rs["shortIds"] = []string{""}
				} else {
					rs["shortIds"] = common.ToStringSlice(sv)
				}
			case []string:
				if len(sv) == 0 {
					rs["shortIds"] = []string{""}
				}
			case []interface{}:
				if len(sv) == 0 {
					rs["shortIds"] = []string{""}
				}
			}
		} else if len(sb.ShortIDs) > 0 {
			rs["shortIds"] = sb.ShortIDs
		} else {
			rs["shortIds"] = []string{""}
		}

		streamSettings["realitySettings"] = rs
	} else if sec == ast.SecurityTLS {
		streamSettings["security"] = "tls"
		ts := map[string]interface{}{}
		if rawTS, ok := streamSettings["tlsSettings"].(map[string]interface{}); ok && rawTS != nil {
			ts = common.CloneMap(rawTS)
		}
		// Xray 26+ removed allowInsecure
		delete(ts, "allowInsecure")
		if rawOCSP, ok := ts["ocspStapling"]; ok {
			ts["ocspStapling"] = common.ParseIntValue(rawOCSP)
		}

		if rawALPN, exists := ts["alpn"]; exists {
			if strALPN, ok := rawALPN.(string); ok {
				if parsed := common.ToStringSlice(strALPN); len(parsed) > 0 {
					ts["alpn"] = parsed
				} else {
					delete(ts, "alpn")
				}
			}
		}
		if rawCurves, exists := ts["curves"]; exists {
			if strCurves, ok := rawCurves.(string); ok {
				if parsed := common.ToStringSlice(strCurves); len(parsed) > 0 {
					ts["curves"] = parsed
				} else {
					delete(ts, "curves")
				}
			}
		}

		hasValidCert := false
		normalizeCertEntry := func(cm map[string]interface{}) {
			if rawCertOCSP, hasOCSP := cm["ocspStapling"]; hasOCSP {
				cm["ocspStapling"] = common.ParseIntValue(rawCertOCSP)
			}
			cf, _ := cm["certificateFile"].(string)
			kf, _ := cm["keyFile"].(string)
			if strings.TrimSpace(cf) != "" && strings.TrimSpace(kf) != "" {
				hasValidCert = true
			}
		}
		if rawCerts, ok := ts["certificates"].([]interface{}); ok && len(rawCerts) > 0 {
			for _, c := range rawCerts {
				if cm, ok := c.(map[string]interface{}); ok {
					normalizeCertEntry(cm)
				}
			}
		} else if typedCerts, ok := ts["certificates"].([]map[string]interface{}); ok && len(typedCerts) > 0 {
			for _, cm := range typedCerts {
				normalizeCertEntry(cm)
			}
		}
		if !hasValidCert && (strings.TrimSpace(sb.CertPath) != "" || strings.TrimSpace(sb.KeyPath) != "") {
			ts["certificates"] = []map[string]interface{}{
				{
					"certificateFile": sb.CertPath,
					"keyFile":         sb.KeyPath,
				},
			}
			hasValidCert = true
		}

		sn, _ := ts["serverName"].(string)
		if strings.TrimSpace(sn) == "" && strings.TrimSpace(sb.SNI) != "" {
			sn = strings.TrimSpace(sb.SNI)
			ts["serverName"] = sn
		}
		if strict && strings.TrimSpace(sn) == "" && !hasValidCert {
			return nil, fmt.Errorf("inbound %q (TLS): SNI (serverName) or certificate files are required", sb.Tag)
		}

		streamSettings["tlsSettings"] = ts
	}

	return streamSettings, nil
}
