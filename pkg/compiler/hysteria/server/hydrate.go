package server

import (
	"encoding/json"
	"fmt"
	"strings"

	"github.com/blackalex1/sentinel-core/pkg/ast"
	"github.com/blackalex1/sentinel-core/pkg/compiler/hysteria/common"
)

func extractHysteriaStreamMap(streamSettings map[string]interface{}) map[string]interface{} {
	if streamSettings == nil {
		return nil
	}
	if hy, ok := streamSettings["hysteria"].(map[string]interface{}); ok {
		return hy
	}
	return nil
}

func hydrateInboundFromHysteriaMap(inbound *ast.ServerInboundSpec, hy map[string]interface{}) {
	if hy == nil {
		return
	}
	if inbound.SNI == "" {
		inbound.SNI = common.MapStr(hy, "sni")
	}
	if inbound.CertMode == "" {
		inbound.CertMode = common.MapStr(hy, "certMode")
	}
	if inbound.CertPath == "" {
		inbound.CertPath = common.MapStr(hy, "certPath")
	}
	if inbound.KeyPath == "" {
		inbound.KeyPath = common.MapStr(hy, "keyPath")
	}
	if inbound.SNIGuard == "" {
		inbound.SNIGuard = common.MapStr(hy, "sniGuard")
	}
	if inbound.ClientCA == "" {
		inbound.ClientCA = common.MapStr(hy, "clientCA")
	}
	if inbound.ECHKeyPath == "" {
		inbound.ECHKeyPath = common.MapStr(hy, "echKeyPath")
	}
	if inbound.ECHConfigList == "" {
		inbound.ECHConfigList = common.MapStr(hy, "echConfigList")
	}
	if inbound.PortHop == "" {
		inbound.PortHop = common.MapStr(hy, "hop", "portHop")
	}
	if !inbound.IgnoreClientBandwidth {
		inbound.IgnoreClientBandwidth = common.MapBool(hy, "ignoreClientBandwidth")
	}
	if inbound.BandwidthUp == "" {
		if v := common.MapBandwidthStr(hy["upMbps"]); v != "" {
			inbound.BandwidthUp = v
		}
	}
	if inbound.BandwidthDown == "" {
		if v := common.MapBandwidthStr(hy["downMbps"]); v != "" {
			inbound.BandwidthDown = v
		}
	}
	if inbound.ObfsType == "" {
		inbound.ObfsType = common.MapStr(hy, "obfsType")
	}
	if inbound.ObfsPassword == "" {
		inbound.ObfsPassword = common.MapStr(hy, "obfsPassword")
	}
	if inbound.MasqType == "" {
		inbound.MasqType = common.MapStr(hy, "masqType")
	}
	if inbound.MasqValue == "" {
		inbound.MasqValue = common.MapStr(hy, "masqValue")
	}
	if inbound.MasqStatusCode == 0 {
		inbound.MasqStatusCode = common.MapInt(hy, "masqStatusCode")
	}
	if len(inbound.MasqHeaders) == 0 {
		if hdrs, ok := hy["masqHeaders"].(map[string]interface{}); ok && len(hdrs) > 0 {
			inbound.MasqHeaders = make(map[string]string, len(hdrs))
			for k, v := range hdrs {
				if ks := strings.TrimSpace(k); ks != "" {
					inbound.MasqHeaders[ks] = fmt.Sprintf("%v", v)
				}
			}
		}
	}
	if !inbound.MasqRewriteHost {
		inbound.MasqRewriteHost = common.MapBool(hy, "masqRewriteHost")
	}
	if !inbound.MasqInsecure {
		inbound.MasqInsecure = common.MapBool(hy, "masqInsecure")
	}
	if inbound.MasqListenHTTP == "" {
		inbound.MasqListenHTTP = common.MapStr(hy, "masqListenHTTP")
	}
	if inbound.MasqListenHTTPS == "" {
		inbound.MasqListenHTTPS = common.MapStr(hy, "masqListenHTTPS")
	}
	if !inbound.MasqForceHTTPS {
		inbound.MasqForceHTTPS = common.MapBool(hy, "masqForceHTTPS")
	}
	if !inbound.DisableUDP {
		inbound.DisableUDP = common.MapBool(hy, "disableUDP")
	}
	if inbound.UDPIdleTimeout == "" {
		inbound.UDPIdleTimeout = common.MapStr(hy, "udpIdleTimeout")
	}
	if !inbound.SpeedTest {
		inbound.SpeedTest = common.MapBool(hy, "speedTest")
	}
	if inbound.TrafficStatsSecret == "" {
		inbound.TrafficStatsSecret = common.MapStr(hy, "trafficStatsSecret")
	}
	if inbound.PrometheusListen == "" {
		inbound.PrometheusListen = common.MapStr(hy, "prometheusListen")
	}
	if inbound.PrometheusPath == "" {
		inbound.PrometheusPath = common.MapStr(hy, "prometheusPath")
	}
	if inbound.ACME == nil {
		if rawDomains := common.MapStr(hy, "acmeDomains"); rawDomains != "" || len(common.MapStrSlice(hy["acmeDomains"])) > 0 {
			domains := common.MapStrSlice(hy["acmeDomains"])
			if len(domains) == 0 && rawDomains != "" {
				for _, d := range strings.Split(rawDomains, ",") {
					if td := strings.TrimSpace(d); td != "" {
						domains = append(domains, td)
					}
				}
			}
			inbound.ACME = &ast.HysteriaACMESpec{
				Domains:    domains,
				Email:      common.MapStr(hy, "acmeEmail"),
				CA:         common.MapStr(hy, "acmeCa"),
				Type:       common.MapStr(hy, "acmeType"),
				ListenHost: common.MapStr(hy, "acmeListenHost"),
				AltPort:    common.MapInt(hy, "acmeAltPort"),
				EABKid:     common.MapStr(hy, "acmeEabKid"),
				EABHmacKey: common.MapStr(hy, "acmeEabHmac"),
			}
		}
	}
	if inbound.QUIC == nil {
		if qm, ok := hy["quic"].(map[string]interface{}); ok && len(qm) > 0 {
			inbound.QUIC = &ast.HysteriaQUICSpec{
				InitStreamReceiveWindow: uint64(common.MapInt(qm, "initStreamReceiveWindow")),
				MaxStreamReceiveWindow:  uint64(common.MapInt(qm, "maxStreamReceiveWindow")),
				InitConnReceiveWindow:   uint64(common.MapInt(qm, "initConnReceiveWindow")),
				MaxConnReceiveWindow:    uint64(common.MapInt(qm, "maxConnReceiveWindow")),
				MaxIdleTimeout:          common.MapStr(qm, "maxIdleTimeout"),
				MaxIncomingStreams:      int64(common.MapInt(qm, "maxIncomingStreams")),
				DisablePathMTUDiscovery: common.MapBool(qm, "disablePathMTUDiscovery"),
			}
		}
	}
	if inbound.HysteriaSniff == nil && common.MapBool(hy, "sniffEnable") {
		inbound.HysteriaSniff = &ast.HysteriaSniffSpec{
			Enable:        true,
			Timeout:       common.MapStr(hy, "sniffTimeout"),
			RewriteDomain: common.MapBool(hy, "sniffRewriteDomain"),
		}
	}
	if inbound.HysteriaACL == nil {
		inlineRules := parseACLInline(hy["aclInline"])
		aclFile := common.MapStr(hy, "aclFile")
		aclGeoip := common.MapStr(hy, "aclGeoip")
		aclGeosite := common.MapStr(hy, "aclGeosite")
		if len(inlineRules) > 0 || aclFile != "" || aclGeoip != "" || aclGeosite != "" {
			inbound.HysteriaACL = &ast.HysteriaACLSpec{
				Inline:  inlineRules,
				File:    aclFile,
				GeoIP:   aclGeoip,
				GeoSite: aclGeosite,
			}
		}
	}
	if len(inbound.HysteriaOutbounds) == 0 {
		switch obs := hy["outboundsJson"].(type) {
		case []interface{}:
			for _, item := range obs {
				if m, ok := item.(map[string]interface{}); ok {
					inbound.HysteriaOutbounds = append(inbound.HysteriaOutbounds, m)
				}
			}
		case string:
			trimmed := strings.TrimSpace(obs)
			if trimmed != "" {
				var parsed []map[string]interface{}
				if json.Unmarshal([]byte(trimmed), &parsed) == nil {
					inbound.HysteriaOutbounds = parsed
				}
			}
		}
	}
}

func buildServerACLConfig(spec *ast.HysteriaACLSpec) map[string]interface{} {
	if spec == nil {
		return nil
	}
	aclObj := map[string]interface{}{}
	if len(spec.Inline) > 0 {
		aclObj["inline"] = spec.Inline
	}
	if f := strings.TrimSpace(spec.File); f != "" {
		aclObj["file"] = f
	}
	if gip := strings.TrimSpace(spec.GeoIP); gip != "" {
		aclObj["geoip"] = gip
	}
	if gs := strings.TrimSpace(spec.GeoSite); gs != "" {
		aclObj["geosite"] = gs
	}
	if gi := strings.TrimSpace(spec.GeoUpdateInterval); gi != "" {
		aclObj["geoUpdateInterval"] = gi
	}
	return aclObj
}

func parseACLInline(raw interface{}) []string {
	var rules []string
	switch v := raw.(type) {
	case []string:
		for _, r := range v {
			if tr := strings.TrimSpace(r); tr != "" {
				rules = append(rules, tr)
			}
		}
	case []interface{}:
		for _, item := range v {
			if tr := strings.TrimSpace(fmt.Sprintf("%v", item)); tr != "" {
				rules = append(rules, tr)
			}
		}
	case string:
		for _, line := range strings.Split(v, "\n") {
			if tr := strings.TrimSpace(line); tr != "" {
				rules = append(rules, tr)
			}
		}
	}
	return rules
}
