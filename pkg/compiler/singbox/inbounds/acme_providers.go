package inbounds

import (
	"fmt"
	"strings"

	"github.com/blackalex1/sentinel-core/pkg/compiler/singbox/common"
)

func sanitizeACMETag(tag string) string {
	var b strings.Builder
	for _, r := range tag {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '-' || r == '_' {
			b.WriteRune(r)
		} else {
			b.WriteByte('-')
		}
	}
	res := strings.Trim(b.String(), "-")
	if res == "" {
		return "default"
	}
	return res
}

func buildACMEProvider(tag string, acmeRaw interface{}, domainsFallback []string, defaultSNI string) (string, map[string]interface{}, error) {
	am := common.ParseMapOrJSON(acmeRaw)
	if len(am) == 0 && len(domainsFallback) == 0 {
		return "", nil, nil
	}
	domains := common.ExtractStringList(am["domain"])
	if len(domains) == 0 {
		domains = common.ExtractStringList(am["domains"])
	}
	if len(domains) == 0 {
		domains = domainsFallback
	}
	if len(domains) == 0 {
		return "", nil, fmt.Errorf("ACME certificate provider for inbound %q requires at least one domain", tag)
	}
	provTag := common.FirstMapStr(am, "tag")
	if provTag == "" {
		provTag = "acme-" + sanitizeACMETag(tag)
	}
	prov := map[string]interface{}{
		"type":   "acme",
		"tag":    provTag,
		"domain": domains,
	}
	if email := common.FirstMapStr(am, "email"); email != "" {
		prov["email"] = email
	}
	if ca := common.FirstMapStr(am, "provider", "ca"); ca != "" {
		prov["provider"] = ca
	}
	if dd := common.FirstMapStr(am, "data_directory", "dataDirectory", "dir"); dd != "" {
		prov["data_directory"] = dd
	}
	if dsn := common.FirstMapStr(am, "default_server_name", "defaultServerName"); dsn != "" {
		prov["default_server_name"] = dsn
	} else if defaultSNI != "" {
		prov["default_server_name"] = defaultSNI
	}
	if p := common.ParseIntValue(common.FirstMapVal(am, "alternative_http_port", "alternativeHttpPort", "altPort")); p > 0 {
		prov["alternative_http_port"] = p
	}
	if p := common.ParseIntValue(common.FirstMapVal(am, "alternative_tls_port", "alternativeTlsPort")); p > 0 {
		prov["alternative_tls_port"] = p
	}
	if b, ok := common.ParseBoolValue(common.FirstMapVal(am, "disable_http_challenge", "disableHttpChallenge")); ok && b {
		prov["disable_http_challenge"] = true
	}
	if b, ok := common.ParseBoolValue(common.FirstMapVal(am, "disable_tls_alpn_challenge", "disableTlsAlpnChallenge")); ok && b {
		prov["disable_tls_alpn_challenge"] = true
	}
	return provTag, prov, nil
}
