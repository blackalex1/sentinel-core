package parser

import (
	"encoding/json"
	"fmt"
	"strconv"
	"strings"

	"github.com/blackalex1/sentinel-core/pkg/ast"
)

type XrayStreamSettings struct {
	Network             string                 `json:"network"`
	Security            string                 `json:"security"`
	RealitySettings     map[string]interface{} `json:"realitySettings"`
	TLSSettings         map[string]interface{} `json:"tlsSettings"`
	WSSettings          map[string]interface{} `json:"wsSettings"`
	GRPCSettings        map[string]interface{} `json:"grpcSettings"`
	HTTPSettings        map[string]interface{} `json:"httpSettings"`
	HTTPUpgradeSettings map[string]interface{} `json:"httpupgradeSettings"`
	XHTTPSettings       map[string]interface{} `json:"xhttpSettings"`
	SplitHTTPSettings   map[string]interface{} `json:"splithttpSettings"`
	TCPSettings         map[string]interface{} `json:"tcpSettings"`
	HysteriaSettings    map[string]interface{} `json:"hysteriaSettings"`
}

type XrayOutbound struct {
	Tag            string                 `json:"tag"`
	Protocol       string                 `json:"protocol"`
	Settings       map[string]interface{} `json:"settings"`
	StreamSettings *XrayStreamSettings    `json:"streamSettings"`
}

type XrayRoutingRule struct {
	Type        string   `json:"type"`
	OutboundTag string   `json:"outboundTag"`
	BalancerTag string   `json:"balancerTag"`
	InboundTag  []string `json:"inboundTag"`
	Network     string   `json:"network"`
	Port        string   `json:"port"`
	Domain      []string `json:"domain"`
	IP          []string `json:"ip"`
}

type XrayBalancer struct {
	Tag      string   `json:"tag"`
	Selector []string `json:"selector"`
}

type XrayRouting struct {
	DomainStrategy string            `json:"domainStrategy"`
	Rules          []XrayRoutingRule `json:"rules"`
	Balancers      []XrayBalancer    `json:"balancers"`
}

type XrayConfigJSON struct {
	ID        string         `json:"id"`
	Remarks   string         `json:"remarks"`
	Outbounds []XrayOutbound `json:"outbounds"`
	Routing   *XrayRouting   `json:"routing"`
}

func isProxyProto(proto string) bool {
	p := strings.ToLower(proto)
	return p != "direct" && p != "freedom" && p != "block" && p != "blackhole" && p != "loopback" && p != "dns" && p != ""
}

// ParseXrayConfigJSON parses an Xray JSON config object into an ast.ServerProfile.
func ParseXrayConfigJSON(rawJSON string) (*ast.ServerProfile, error) {
	var cfg XrayConfigJSON
	if err := json.Unmarshal([]byte(rawJSON), &cfg); err != nil {
		// Also try unmarshaling directly as an XrayOutbound
		var ob XrayOutbound
		if err2 := json.Unmarshal([]byte(rawJSON), &ob); err2 == nil && ob.Protocol != "" {
			return convertOutboundToProfile(&ob, "")
		}
		return nil, fmt.Errorf("failed to unmarshal xray config json: %w", err)
	}

	if len(cfg.Outbounds) == 0 {
		return nil, fmt.Errorf("no outbounds found in xray config")
	}

	// Collect proxy outbounds and map by tag
	var proxyOutbounds []*XrayOutbound
	outboundByTag := make(map[string]*XrayOutbound)
	for i := range cfg.Outbounds {
		ob := &cfg.Outbounds[i]
		if isProxyProto(ob.Protocol) {
			proxyOutbounds = append(proxyOutbounds, ob)
			if ob.Tag != "" {
				outboundByTag[ob.Tag] = ob
			}
		}
	}

	if len(proxyOutbounds) == 0 {
		return nil, fmt.Errorf("no supported proxy outbound found in xray config")
	}

	var targetOb *XrayOutbound

	// 1. If remarks suggest gRPC/TLS/SIM/Anti-jamming bypass, prioritize matching streamSettings
	remLower := strings.ToLower(cfg.Remarks)
	if strings.Contains(remLower, "sim") || strings.Contains(remLower, "глушил") || strings.Contains(remLower, "grpc") {
		for _, ob := range proxyOutbounds {
			if ob.StreamSettings != nil && strings.ToLower(ob.StreamSettings.Network) == "grpc" {
				targetOb = ob
				break
			}
		}
	}

	// 2. Check routing rules for target outbound
	if targetOb == nil && cfg.Routing != nil {
		for _, rule := range cfg.Routing.Rules {
			if rule.OutboundTag != "" && isProxyProto(rule.OutboundTag) {
				if ob, ok := outboundByTag[rule.OutboundTag]; ok {
					targetOb = ob
					break
				}
			}
		}
		if targetOb == nil {
			for _, b := range cfg.Routing.Balancers {
				for _, sel := range b.Selector {
					for _, ob := range proxyOutbounds {
						if strings.HasPrefix(ob.Tag, sel) || ob.Tag == sel {
							targetOb = ob
							break
						}
					}
					if targetOb != nil {
						break
					}
				}
				if targetOb != nil {
					break
				}
			}
		}
	}

	// 3. Fallback to the first proxy outbound
	if targetOb == nil {
		targetOb = proxyOutbounds[0]
	}

	profile, err := convertOutboundToProfile(targetOb, cfg.Remarks)
	if err != nil {
		return nil, err
	}
	if cfg.Remarks != "" {
		profile.Name = cfg.Remarks
	}
	profile.RawJSONConfig = rawJSON
	return profile, nil
}

func convertOutboundToProfile(ob *XrayOutbound, defaultName string) (*ast.ServerProfile, error) {
	proto := strings.ToLower(ob.Protocol)
	profile := &ast.ServerProfile{
		Protocol: proto,
		Name:     defaultName,
	}
	if profile.Name == "" {
		profile.Name = ob.Tag
	}

	applyXrayOutboundSettings(profile, proto, ob.Settings)
	applyXrayStreamSettings(profile, ob.StreamSettings)

	if profile.Address == "" || profile.Port <= 0 {
		return nil, fmt.Errorf("invalid server address '%s' or port %d in outbound %s", profile.Address, profile.Port, ob.Tag)
	}

	profile.Normalize()
	return profile, nil
}

func applyXrayOutboundSettings(profile *ast.ServerProfile, proto string, settings map[string]interface{}) {
	if settings == nil {
		return
	}
	switch proto {
	case ast.ProtoVLESS, ast.ProtoVMess:
		vnext, ok := settings["vnext"].([]interface{})
		if !ok || len(vnext) == 0 {
			return
		}
		firstV, ok := vnext[0].(map[string]interface{})
		if !ok {
			return
		}
		profile.Address, _ = firstV["address"].(string)
		profile.Port = getIntVal(firstV["port"])
		if users, ok := firstV["users"].([]interface{}); ok && len(users) > 0 {
			if firstU, ok := users[0].(map[string]interface{}); ok {
				profile.UUID, _ = firstU["id"].(string)
				profile.Flow, _ = firstU["flow"].(string)
				profile.Encryption, _ = firstU["encryption"].(string)
				if sec, ok := firstU["security"].(string); ok && sec != "" {
					profile.Cipher = sec
				}
			}
		}
	case ast.ProtoTrojan, ast.ProtoShadowsocks:
		servers, ok := settings["servers"].([]interface{})
		if !ok || len(servers) == 0 {
			return
		}
		firstS, ok := servers[0].(map[string]interface{})
		if !ok {
			return
		}
		profile.Address, _ = firstS["address"].(string)
		profile.Port = getIntVal(firstS["port"])
		profile.Password, _ = firstS["password"].(string)
		if method, ok := firstS["method"].(string); ok {
			profile.Cipher = method
		}
		if cipher, ok := firstS["cipher"].(string); ok {
			profile.Cipher = cipher
		}
	case ast.ProtoSocks, ast.ProtoHTTP:
		servers, ok := settings["servers"].([]interface{})
		if !ok || len(servers) == 0 {
			return
		}
		firstS, ok := servers[0].(map[string]interface{})
		if !ok {
			return
		}
		profile.Address, _ = firstS["address"].(string)
		profile.Port = getIntVal(firstS["port"])
		if users, ok := firstS["users"].([]interface{}); ok && len(users) > 0 {
			if firstU, ok := users[0].(map[string]interface{}); ok {
				profile.Username, _ = firstU["user"].(string)
				profile.Password, _ = firstU["pass"].(string)
			}
		}
	case ast.ProtoHysteria2, "hysteria":
		if addr, ok := settings["address"].(string); ok && addr != "" {
			profile.Address = addr
		}
		if p := getIntVal(settings["port"]); p > 0 {
			profile.Port = p
		}
	case ast.ProtoWireGuard:
		profile.PrivateKey, _ = settings["secretKey"].(string)
		profile.MTU = getIntVal(settings["mtu"])
		if addrs, ok := settings["address"].([]interface{}); ok {
			for _, a := range addrs {
				if s, ok := a.(string); ok && s != "" {
					profile.LocalAddress = append(profile.LocalAddress, s)
				}
			}
		}
		if peers, ok := settings["peers"].([]interface{}); ok && len(peers) > 0 {
			if p0, ok := peers[0].(map[string]interface{}); ok {
				profile.PeerPublicKey, _ = p0["publicKey"].(string)
				profile.PreSharedKey, _ = p0["preSharedKey"].(string)
				if ep, ok := p0["endpoint"].(string); ok && ep != "" {
					if idx := strings.LastIndex(ep, ":"); idx != -1 {
						profile.Address = strings.Trim(ep[:idx], "[]")
						profile.Port, _ = strconv.Atoi(ep[idx+1:])
					}
				}
			}
		}
		if resList, ok := settings["reserved"].([]interface{}); ok {
			for _, r := range resList {
				profile.ReservedBytes = append(profile.ReservedBytes, getIntVal(r))
			}
		}
	}
}

func applyXrayStreamSettings(profile *ast.ServerProfile, ss *XrayStreamSettings) {
	if ss == nil {
		return
	}
	profile.Transport = ss.Network
	profile.Security = ss.Security

	if ss.RealitySettings != nil {
		profile.Security = ast.SecurityReality
		profile.SNI, _ = ss.RealitySettings["serverName"].(string)
		profile.PublicKey, _ = ss.RealitySettings["publicKey"].(string)
		profile.ShortID, _ = ss.RealitySettings["shortId"].(string)
		profile.SpiderX, _ = ss.RealitySettings["spiderX"].(string)
		profile.Fingerprint, _ = ss.RealitySettings["fingerprint"].(string)
	}

	if ss.TLSSettings != nil {
		if profile.Security == "" || profile.Security == ast.SecurityNone {
			profile.Security = ast.SecurityTLS
		}
		if s, ok := ss.TLSSettings["serverName"].(string); ok && s != "" {
			profile.SNI = s
		}
		if fp, ok := ss.TLSSettings["fingerprint"].(string); ok {
			profile.Fingerprint = fp
		}
		if pin, ok := ss.TLSSettings["pinnedPeerCertSha256"].(string); ok {
			profile.PinnedPeerCertSha256 = pin
		}
		if insec, ok := ss.TLSSettings["allowInsecure"].(bool); ok {
			profile.Insecure = insec
		}
		if alpnList, ok := ss.TLSSettings["alpn"].([]interface{}); ok {
			for _, item := range alpnList {
				if str, ok := item.(string); ok && str != "" {
					profile.ALPN = append(profile.ALPN, str)
				}
			}
		}
	}

	if ss.GRPCSettings != nil {
		profile.Transport = ast.TransportGRPC
		profile.ServiceName, _ = ss.GRPCSettings["serviceName"].(string)
		if auth, ok := ss.GRPCSettings["authority"].(string); ok && auth != "" {
			profile.Host = auth
		}
	}

	if ss.WSSettings != nil {
		profile.Transport = ast.TransportWS
		profile.Path, _ = ss.WSSettings["path"].(string)
		if headers, ok := ss.WSSettings["headers"].(map[string]interface{}); ok {
			if host, ok := headers["Host"].(string); ok && host != "" {
				profile.Host = host
			}
		}
	}

	if ss.TCPSettings != nil {
		if hdr, ok := ss.TCPSettings["header"].(map[string]interface{}); ok {
			if hType, _ := hdr["type"].(string); hType != "" {
				profile.HeaderType = hType
			}
			if req, ok := hdr["request"].(map[string]interface{}); ok {
				if paths, ok := req["path"].([]interface{}); ok && len(paths) > 0 {
					if p0, ok := paths[0].(string); ok && p0 != "" {
						profile.Path = p0
					}
				}
				if headers, ok := req["headers"].(map[string]interface{}); ok {
					if hosts, ok := headers["Host"].([]interface{}); ok && len(hosts) > 0 {
						if h0, ok := hosts[0].(string); ok && h0 != "" {
							profile.Host = h0
						}
					} else if hStr, ok := headers["Host"].(string); ok && hStr != "" {
						profile.Host = hStr
					}
				}
			}
		}
	}

	if ss.HTTPSettings != nil {
		profile.Transport = ast.TransportH2
		profile.Path, _ = ss.HTTPSettings["path"].(string)
		if hosts, ok := ss.HTTPSettings["host"].([]interface{}); ok && len(hosts) > 0 {
			if h0, ok := hosts[0].(string); ok && h0 != "" {
				profile.Host = h0
			}
		}
	}

	if ss.HTTPUpgradeSettings != nil {
		profile.Transport = ast.TransportHTTPUpgrade
		profile.Path, _ = ss.HTTPUpgradeSettings["path"].(string)
		if host, ok := ss.HTTPUpgradeSettings["host"].(string); ok && host != "" {
			profile.Host = host
		}
	}

	xhttp := ss.XHTTPSettings
	if xhttp == nil {
		xhttp = ss.SplitHTTPSettings
	}
	if xhttp != nil {
		profile.Transport = ast.TransportXHTTP
		profile.Path, _ = xhttp["path"].(string)
		profile.Host, _ = xhttp["host"].(string)
		profile.XHTTPMode, _ = xhttp["mode"].(string)
	}

	if ss.HysteriaSettings != nil {
		if auth, ok := ss.HysteriaSettings["auth"].(string); ok && auth != "" {
			if idx := strings.Index(auth, ":"); idx != -1 {
				profile.Username = auth[:idx]
				profile.Password = auth[idx+1:]
			} else {
				profile.Password = auth
			}
		}
	}
}

func getIntVal(v interface{}) int {
	switch val := v.(type) {
	case float64:
		return int(val)
	case int:
		return val
	case string:
		p, _ := strconv.Atoi(val)
		return p
	default:
		return 0
	}
}
