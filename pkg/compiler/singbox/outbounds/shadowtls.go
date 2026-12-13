package outbounds

import (
	"strconv"

	"github.com/blackalex1/sentinel-core/pkg/ast"
)

// buildShadowTLSOutbound compiles an ast.ServerProfile into a Sing-box ShadowTLS outbound object.
func buildShadowTLSOutbound(tag string, node *ast.ServerProfile) (map[string]interface{}, error) {
	return buildShadowTLSOutboundMap(tag, node), nil
}

func buildShadowTLSOutboundMap(tag string, node *ast.ServerProfile) map[string]interface{} {
	version := 3
	if node.ShadowTLSVersion > 0 {
		version = node.ShadowTLSVersion
	}

	password := node.ShadowTLSPassword
	if password == "" {
		password = node.Password
	}

	out := map[string]interface{}{
		"type":        "shadowtls",
		"tag":         tag,
		"server":      node.Address,
		"server_port": node.Port,
		"version":     version,
		"password":    password,
	}

	tlsCopy := *node
	tlsCopy.Security = ast.SecurityTLS
	if tlsCopy.SNI == "" {
		tlsCopy.SNI = node.ShadowTLSSNI
	}
	tlsMap := buildTLS(&tlsCopy)
	if tlsMap == nil {
		tlsMap = map[string]interface{}{
			"enabled": true,
		}
		if tlsCopy.SNI != "" {
			tlsMap["server_name"] = tlsCopy.SNI
		}
		if node.Fingerprint != "" {
			tlsMap["utls"] = map[string]interface{}{
				"enabled":     true,
				"fingerprint": node.Fingerprint,
			}
		}
	}
	if version != 2 {
		// Sing-box ShadowTLS outbound only permits ECH in ShadowTLS v2.
		delete(tlsMap, "ech")
	}
	out["tls"] = tlsMap

	applyDialerOptions(out, node)
	return out
}

func compileRawShadowTLSOutbound(tag string, sMap, tsMap map[string]interface{}) map[string]interface{} {
	node := &ast.ServerProfile{
		Protocol:         ast.ProtoShadowTLS,
		Port:             443,
		ShadowTLSVersion: 3,
	}
	if sMap != nil {
		if s, ok := sMap["host"].(string); ok && s != "" {
			node.Address = s
		} else if s, ok := sMap["address"].(string); ok && s != "" {
			node.Address = s
		} else if s, ok := sMap["server"].(string); ok && s != "" {
			node.Address = s
		}
		if p, ok := sMap["port"].(float64); ok && p > 0 {
			node.Port = int(p)
		} else if p, ok := sMap["server_port"].(float64); ok && p > 0 {
			node.Port = int(p)
		}
		if v, ok := sMap["shadowTlsVersion"].(float64); ok && v > 0 {
			node.ShadowTLSVersion = int(v)
		} else if v, ok := sMap["version"].(float64); ok && v > 0 {
			node.ShadowTLSVersion = int(v)
		} else if vs, ok := sMap["shadowTlsVersion"].(string); ok && vs != "" {
			if parsed, err := strconv.Atoi(vs); err == nil && parsed > 0 {
				node.ShadowTLSVersion = parsed
			}
		}
		if pwd, ok := sMap["shadowTlsPassword"].(string); ok && pwd != "" {
			node.ShadowTLSPassword = pwd
		} else if pwd, ok := sMap["password"].(string); ok && pwd != "" {
			node.ShadowTLSPassword = pwd
		}
		if sni, ok := sMap["shadowTlsSni"].(string); ok && sni != "" {
			node.ShadowTLSSNI = sni
		} else if sni, ok := sMap["sni"].(string); ok && sni != "" {
			node.ShadowTLSSNI = sni
		}
		if fp, ok := sMap["fingerprint"].(string); ok && fp != "" {
			node.Fingerprint = fp
		}
	}
	hydrateRawServerProfileTLS(node, sMap, tsMap)
	applyRawDialerFieldsToNode(node, sMap, tsMap)
	return buildShadowTLSOutboundMap(tag, node)
}
