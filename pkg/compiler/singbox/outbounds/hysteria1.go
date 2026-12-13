package outbounds

import (
	"fmt"

	"github.com/blackalex1/sentinel-core/pkg/ast"
	"github.com/blackalex1/sentinel-core/pkg/compiler/singbox/common"
)

func buildHysteria1Outbound(tag string, node *ast.ServerProfile) (map[string]interface{}, error) {
	if node.Address == "" {
		return nil, fmt.Errorf("hysteria1 outbound %q requires server address", tag)
	}
	out := map[string]interface{}{
		"type":   "hysteria",
		"tag":    tag,
		"server": node.Address,
	}
	applyRawHysteria2Ports(out, node.PortHopping, node.Extra)
	if _, hasPorts := out["server_ports"]; !hasPorts {
		out["server_port"] = node.Port
	}
	if node.BandwidthUp != "" {
		if up := common.ParseBandwidth(node.BandwidthUp); up > 0 {
			out["up_mbps"] = up
		} else {
			out["up"] = node.BandwidthUp
		}
	}
	if node.BandwidthDown != "" {
		if down := common.ParseBandwidth(node.BandwidthDown); down > 0 {
			out["down_mbps"] = down
		} else {
			out["down"] = node.BandwidthDown
		}
	}
	if node.Password != "" {
		out["auth_str"] = node.Password
	}
	if node.ObfsPassword != "" {
		out["obfs"] = node.ObfsPassword
	}

	tlsMap := buildTLS(node)
	if tlsMap == nil {
		tlsCopy := *node
		tlsCopy.Security = ast.SecurityTLS
		tlsMap = buildTLS(&tlsCopy)
	}
	if tlsMap != nil {
		delete(tlsMap, "utls")
		out["tls"] = tlsMap
	}

	applyDialerOptions(out, node)
	return out, nil
}

func compileRawHysteria1Outbound(tag string, sMap, tsMap map[string]interface{}) map[string]interface{} {
	node := &ast.ServerProfile{
		Protocol: ast.ProtoHysteria1,
		Port:     443,
	}
	if sMap != nil {
		node.Address = common.FirstMapStr(sMap, "server", "address", "host")
		if p := common.ParseIntValue(common.FirstMapVal(sMap, "port", "server_port")); p > 0 {
			node.Port = p
		}
		node.Password = common.FirstMapStr(sMap, "auth_str", "password", "auth")
		node.ObfsPassword = common.FirstMapStr(sMap, "obfs", "obfs_password", "obfsPassword")
		node.PortHopping = common.FirstMapStr(sMap, "port_hopping", "portHopping", "hop")
		if up := common.ParseIntValue(common.FirstMapVal(sMap, "up_mbps", "upMbps")); up > 0 {
			node.BandwidthUp = fmt.Sprintf("%d mbps", up)
		} else if us := common.FirstMapStr(sMap, "up", "bandwidthUp"); us != "" {
			node.BandwidthUp = us
		}
		if down := common.ParseIntValue(common.FirstMapVal(sMap, "down_mbps", "downMbps")); down > 0 {
			node.BandwidthDown = fmt.Sprintf("%d mbps", down)
		} else if ds := common.FirstMapStr(sMap, "down", "bandwidthDown"); ds != "" {
			node.BandwidthDown = ds
		}
	}
	hydrateRawServerProfileTLS(node, sMap, tsMap)
	applyRawDialerFieldsToNode(node, sMap, tsMap)
	out, _ := buildHysteria1Outbound(tag, node)
	return out
}
