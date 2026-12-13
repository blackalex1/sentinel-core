package adapter

import "github.com/blackalex1/sentinel-core/pkg/ast"

func mapParametersToProfile(p *ast.ServerProfile, m map[string]interface{}) {
	mapCoreAndTransportParams(p, m)
	mapProtocolSpecificParams(p, m)
	mapExtendedXrayParams(p, m)

	// Preserve raw parameters in Extra so nested/protocol-specific compiler keys are always accessible.
	if p.Extra == nil {
		p.Extra = make(map[string]interface{})
	}
	for k, v := range m {
		if _, exists := p.Extra[k]; !exists {
			p.Extra[k] = v
		}
	}

	mapSingboxParams(p, m)
}

func mapCoreAndTransportParams(p *ast.ServerProfile, m map[string]interface{}) {
	// Credentials
	if v := paramString(m, "uuid", "UUID"); v != "" {
		p.UUID = v
	}
	if v := paramString(m, "password", "pass", "pwd", "auth"); v != "" {
		p.Password = v
	}
	if v := paramString(m, "username", "user"); v != "" {
		p.Username = v
	}

	// TLS & Reality
	if v := paramString(m, "sni", "server_name", "serverName"); v != "" {
		p.SNI = v
	}
	if v := paramString(m, "host", "wsHost", "ws_host", "httpHost", "authority"); v != "" {
		p.Host = v
	}
	if v := paramString(m, "fingerprint", "fp"); v != "" {
		p.Fingerprint = v
	}
	if v := paramString(m, "public_key", "publicKey", "pbk"); v != "" {
		p.PublicKey = v
	}
	if v := paramString(m, "short_id", "shortId", "sid"); v != "" {
		p.ShortID = v
	}
	if v := paramString(m, "spider_x", "spiderX", "spx"); v != "" {
		p.SpiderX = v
	}
	if alpn := paramStringSlice(m, "alpn", "ALPN"); len(alpn) > 0 {
		p.ALPN = alpn
	}
	if v := paramString(m, "pinned_peer_cert_sha256", "pinnedPeerCertSha256", "pinSHA256", "pcs"); v != "" {
		p.PinnedPeerCertSha256 = v
	}
	p.Insecure = paramBool(m, "insecure", "allowInsecure", "allow_insecure")
	p.PostQuantum = paramBool(m, "post_quantum", "postQuantum", "pq", "kyber")

	// Flow, Encryption & Mux
	if v := paramString(m, "flow", "Flow"); v != "" {
		p.Flow = v
	}
	if v := paramString(m, "encryption"); v != "" {
		p.Encryption = v
	}
	p.Mux = paramBool(m, "mux", "multiplex")

	// Transport
	if v := paramString(m, "path", "Path"); v != "" {
		p.Path = v
	}
	if v := paramString(m, "service_name", "serviceName", "grpc_service"); v != "" {
		p.ServiceName = v
	}
	if v := paramString(m, "header_type", "headerType"); v != "" {
		p.HeaderType = v
	}
	if v := paramString(m, "xhttp_mode", "xhttpMode", "mode"); v != "" {
		p.XHTTPMode = v
	}
	if paramBool(m, "multi_mode", "multiMode") {
		p.MultiMode = true
	}
}
