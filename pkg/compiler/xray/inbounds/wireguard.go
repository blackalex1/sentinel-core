package inbounds

import (
	"fmt"
	"strings"

	"github.com/blackalex1/sentinel-core/pkg/ast"
	"github.com/blackalex1/sentinel-core/pkg/compiler/xray/common"
	"github.com/blackalex1/sentinel-core/pkg/crypto"
)

func buildWireGuardInbound(sb *ast.ServerInboundSpec) (map[string]interface{}, error) {
	listenAddr := sb.ListenAddress
	if listenAddr == "" {
		listenAddr = "0.0.0.0"
	}

	settings := map[string]interface{}{}
	if sb.RawSettings != nil {
		settings = common.CloneMap(sb.RawSettings)
	}

	if sk, _ := settings["secretKey"].(string); strings.TrimSpace(sk) == "" {
		if strings.TrimSpace(sb.PrivateKey) != "" {
			settings["secretKey"] = sb.PrivateKey
		} else {
			kp, err := crypto.GenerateWireGuardKeyPair()
			if err != nil {
				return nil, err
			}
			settings["secretKey"] = kp.PrivateKey
		}
	}
	delete(settings, "clients")
	delete(settings, "privateKey")
	if rawMTU, ok := settings["mtu"]; !ok {
		settings["mtu"] = 1420
	} else {
		mtuInt := common.ParseIntValue(rawMTU)
		if mtuInt <= 0 {
			mtuInt = 1420
		}
		settings["mtu"] = mtuInt
	}
	if rawWorkers, ok := settings["workers"]; ok {
		w := common.ParseIntValue(rawWorkers)
		if w > 0 {
			settings["workers"] = w
		} else {
			delete(settings, "workers")
		}
	}

	// Normalize peers from settings.peers or fallback to Clients
	if rawPeers, ok := settings["peers"].([]interface{}); ok && len(rawPeers) > 0 {
		peers := make([]map[string]interface{}, 0, len(rawPeers))
		for _, rp := range rawPeers {
			if pm, ok := rp.(map[string]interface{}); ok {
				pCopy := common.CloneMap(pm)
				if rawAIPs, exists := pCopy["allowedIPs"]; exists {
					if aList := common.ToStringSlice(rawAIPs); len(aList) > 0 {
						pCopy["allowedIPs"] = aList
					}
				}
				if rawKA, exists := pCopy["keepAlive"]; exists {
					pCopy["keepAlive"] = common.ParseIntValue(rawKA)
				}
				peers = append(peers, pCopy)
			}
		}
		settings["peers"] = peers
	} else if len(sb.Clients) > 0 {
		peers := make([]map[string]interface{}, 0, len(sb.Clients))
		for idx, c := range sb.Clients {
			pub := c.Password
			if pub == "" {
				pub = c.ID
			}
			if pub == "" {
				pub = c.UUID
			}
			peer := map[string]interface{}{
				"publicKey": pub,
			}
			if len(c.AllowedIPs) > 0 {
				peer["allowedIPs"] = c.AllowedIPs
			} else {
				peer["allowedIPs"] = []string{fmt.Sprintf("10.0.0.%d/32", idx+2)}
			}
			if c.PreSharedKey != "" {
				peer["preSharedKey"] = c.PreSharedKey
			}
			if c.KeepAlive > 0 {
				peer["keepAlive"] = c.KeepAlive
			}
			peers = append(peers, peer)
		}
		settings["peers"] = peers
	}

	out := map[string]interface{}{
		"tag":      sb.Tag,
		"port":     sb.Port,
		"listen":   listenAddr,
		"protocol": "wireguard",
		"settings": settings,
		"sniffing": buildSniffing(sb),
	}
	if len(sb.FinalMask) > 0 || (sb.StreamSettings != nil && sb.StreamSettings["finalmask"] != nil) {
		fm := sb.FinalMask
		if len(fm) == 0 {
			if raw, ok := sb.StreamSettings["finalmask"].(map[string]interface{}); ok {
				fm = raw
			}
		}
		if len(fm) > 0 {
			out["streamSettings"] = map[string]interface{}{"finalmask": fm}
		}
	}
	return out, nil
}
