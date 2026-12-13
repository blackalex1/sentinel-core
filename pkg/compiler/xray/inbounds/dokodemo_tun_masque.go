package inbounds

import (
	"strings"

	"github.com/blackalex1/sentinel-core/pkg/ast"
	"github.com/blackalex1/sentinel-core/pkg/compiler/xray/common"
)

func buildDokodemoInbound(sb *ast.ServerInboundSpec) (map[string]interface{}, error) {
	listenAddr := sb.ListenAddress
	if listenAddr == "" {
		listenAddr = "0.0.0.0"
	}

	settings := map[string]interface{}{}
	if sb.RawSettings != nil {
		settings = common.CloneMap(sb.RawSettings)
	}
	if addr, _ := settings["address"].(string); strings.TrimSpace(addr) == "" {
		settings["address"] = "127.0.0.1"
	}
	if netVal, _ := settings["network"].(string); strings.TrimSpace(netVal) == "" {
		settings["network"] = "tcp,udp"
	}
	for _, intKey := range []string{"port", "timeout", "userLevel"} {
		if rawVal, exists := settings[intKey]; exists {
			settings[intKey] = common.ParseIntValue(rawVal)
		}
	}

	return map[string]interface{}{
		"tag":      sb.Tag,
		"port":     sb.Port,
		"listen":   listenAddr,
		"protocol": "dokodemo-door",
		"settings": settings,
		"sniffing": buildSniffing(sb),
	}, nil
}

func buildTunInbound(sb *ast.ServerInboundSpec) (map[string]interface{}, error) {
	settings := map[string]interface{}{}
	if sb.RawSettings != nil {
		settings = common.CloneMap(sb.RawSettings)
	}
	if name, _ := settings["name"].(string); strings.TrimSpace(name) == "" {
		settings["name"] = "xray0"
	}
	if rawMTU, ok := settings["MTU"]; ok {
		settings["MTU"] = common.ParseIntValue(rawMTU)
	} else if m, okLower := settings["mtu"]; okLower {
		settings["MTU"] = common.ParseIntValue(m)
		delete(settings, "mtu")
	} else {
		settings["MTU"] = 1500
	}
	if rawUL, exists := settings["userLevel"]; exists {
		settings["userLevel"] = common.ParseIntValue(rawUL)
	}
	if rawAOI, exists := settings["autoOutboundsInterface"]; exists {
		switch v := rawAOI.(type) {
		case bool:
			if v {
				settings["autoOutboundsInterface"] = "auto"
			} else {
				delete(settings, "autoOutboundsInterface")
			}
		case string:
			if strings.TrimSpace(v) == "" {
				delete(settings, "autoOutboundsInterface")
			} else {
				settings["autoOutboundsInterface"] = strings.TrimSpace(v)
			}
		}
	}
	if rawASRT, exists := settings["autoSystemRoutingTable"]; exists {
		switch v := rawASRT.(type) {
		case bool:
			if v {
				settings["autoSystemRoutingTable"] = []string{"auto"}
			} else {
				delete(settings, "autoSystemRoutingTable")
			}
		default:
			if rtSlice := common.ToStringSlice(rawASRT); len(rtSlice) > 0 {
				settings["autoSystemRoutingTable"] = rtSlice
			} else {
				delete(settings, "autoSystemRoutingTable")
			}
		}
	}
	if rawDNS, exists := settings["DNS"]; exists {
		if dSlice := common.ToStringSlice(rawDNS); len(dSlice) > 0 {
			settings["DNS"] = dSlice
		} else {
			delete(settings, "DNS")
		}
	}
	if rawGw, exists := settings["gateway"]; exists {
		if gwSlice := common.ToStringSlice(rawGw); len(gwSlice) > 0 {
			settings["gateway"] = gwSlice
		} else {
			delete(settings, "gateway")
		}
	}

	res := map[string]interface{}{
		"tag":      sb.Tag,
		"protocol": "tun",
		"settings": settings,
		"sniffing": buildSniffing(sb),
	}
	if sb.Port > 0 {
		res["port"] = sb.Port
	}
	return res, nil
}

func buildMasqueInbound(sb *ast.ServerInboundSpec, strict bool) (map[string]interface{}, error) {
	listenAddr := sb.ListenAddress
	if listenAddr == "" {
		listenAddr = "0.0.0.0"
	}

	settings := map[string]interface{}{}
	if sb.RawSettings != nil {
		settings = common.CloneMap(sb.RawSettings)
	}

	// Xray 26 MasqueServerConfig.address requires []string
	addrs := common.ToStringSlice(settings["address"])
	if len(addrs) == 0 {
		addrs = []string{"10.0.0.1/24"}
	}
	settings["address"] = addrs

	if len(sb.Clients) > 0 {
		clients := make([]map[string]interface{}, 0, len(sb.Clients))
		for _, c := range sb.Clients {
			pass := c.Password
			if pass == "" {
				pass = c.ID
			}
			if pass == "" {
				pass = c.UUID
			}
			cl := map[string]interface{}{"pass": pass}
			if c.Email != "" {
				cl["email"] = c.Email
			}
			clients = append(clients, cl)
		}
		settings["clients"] = clients
	}

	specCopy := *sb
	specCopy.Transport = "masque"
	if specCopy.Security == "" {
		specCopy.Security = ast.SecurityTLS
	}
	streamSettings, err := buildStreamSettingsWithStrict(&specCopy, strict)
	if err != nil {
		return nil, err
	}

	return map[string]interface{}{
		"tag":            sb.Tag,
		"port":           sb.Port,
		"listen":         listenAddr,
		"protocol":       "masque",
		"settings":       settings,
		"streamSettings": streamSettings,
		"sniffing":       buildSniffing(sb),
	}, nil
}
