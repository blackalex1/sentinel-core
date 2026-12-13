package adapter

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"strconv"
	"strings"

	"github.com/blackalex1/sentinel-core/pkg/ast"
)

// ActiveCoresPlan reports which server proxy cores are required for the current panel snapshot.
type ActiveCoresPlan struct {
	Xray     bool `json:"xray"`
	Singbox  bool `json:"singbox"`
	Hysteria bool `json:"hysteria"`
}

// HysteriaInboundPlan describes compiled metadata and config for a single enabled Hysteria 2 inbound.
type HysteriaInboundPlan struct {
	InboundID          int    `json:"inbound_id"`
	Port               int    `json:"port"`
	Tag                string `json:"tag"`
	AdminPort          int    `json:"admin_port"`
	CertMode           string `json:"cert_mode"`
	CertPath           string `json:"cert_path,omitempty"`
	KeyPath            string `json:"key_path,omitempty"`
	NeedsSelfSigned    bool   `json:"needs_self_signed"`
	ActiveClientsCount int    `json:"active_clients_count"`
	ConfigJSON         string `json:"config_json,omitempty"`
	ConfigSHA256       string `json:"config_sha256,omitempty"`
}

// ReconcilePlan contains full reconciled core states, compiled configs, hashes, and runtime endpoints.
type ReconcilePlan struct {
	Success           bool                  `json:"success"`
	Error             string                `json:"error,omitempty"`
	ActiveCores       ActiveCoresPlan       `json:"active_cores"`
	XrayAPIAddr       string                `json:"xray_api_addr"`
	XrayConfigJSON    string                `json:"xray_config_json,omitempty"`
	XrayConfigSHA256  string                `json:"xray_config_sha256,omitempty"`
	SingboxConfigJSON string                `json:"singbox_config_json,omitempty"`
	SingboxSHA256     string                `json:"singbox_config_sha256,omitempty"`
	ClashAddr         string                `json:"clash_addr"`
	ClashSecret       string                `json:"clash_secret,omitempty"`
	FailoverGroups    []FailoverGroup       `json:"failover_groups"`
	HysteriaInbounds  []HysteriaInboundPlan `json:"hysteria_inbounds"`
	KnownHysteriaIDs  []int                 `json:"known_hysteria_ids"`
	Warnings          []string              `json:"warnings,omitempty"`
}

func sha256HexString(s string) string {
	if s == "" {
		return ""
	}
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:])
}

func extractXrayAPIAddress(compiledJSON string) string {
	const fallback = "127.0.0.1:10085"
	if strings.TrimSpace(compiledJSON) == "" {
		return fallback
	}
	var cfg map[string]interface{}
	if json.Unmarshal([]byte(compiledJSON), &cfg) != nil || cfg == nil {
		return fallback
	}
	inbounds, _ := cfg["inbounds"].([]interface{})
	for _, raw := range inbounds {
		ib, ok := raw.(map[string]interface{})
		if !ok || strVal(ib["tag"]) != "api" {
			continue
		}
		port := paramInt(ib, "port")
		if port <= 0 {
			continue
		}
		listen := strings.TrimSpace(strVal(ib["listen"]))
		if listen == "" || listen == "0.0.0.0" || listen == "::" {
			listen = "127.0.0.1"
		}
		return fmt.Sprintf("%s:%d", listen, port)
	}
	return fallback
}

func extractHysteriaAdminPort(compiledJSON string) int {
	if strings.TrimSpace(compiledJSON) == "" {
		return 0
	}
	var cfg map[string]interface{}
	if json.Unmarshal([]byte(compiledJSON), &cfg) != nil || cfg == nil {
		return 0
	}
	ts, _ := cfg["trafficStats"].(map[string]interface{})
	if ts == nil {
		return 0
	}
	listen := strings.TrimSpace(strVal(ts["listen"]))
	if idx := strings.LastIndex(listen, ":"); idx >= 0 {
		if p, err := strconv.Atoi(listen[idx+1:]); err == nil && p > 0 {
			return p
		}
	}
	return 0
}

// PlanPanelReconcile computes exact active core flags, compiled JSON configs, hashes, and runtime API metadata from PanelSnapshot.
func PlanPanelReconcile(snap PanelSnapshot) ReconcilePlan {
	plan := ReconcilePlan{
		Success:          true,
		XrayAPIAddr:      "127.0.0.1:10085",
		ClashAddr:        "127.0.0.1:9090",
		FailoverGroups:   []FailoverGroup{},
		HysteriaInbounds: []HysteriaInboundPlan{},
		KnownHysteriaIDs: []int{},
	}

	var activeHysteriaRecords []PanelInboundRecord
	for _, ib := range snap.Inbounds {
		proto := strings.ToLower(strings.TrimSpace(ib.Protocol))
		if proto == "hysteria2" {
			plan.KnownHysteriaIDs = append(plan.KnownHysteriaIDs, ib.ID)
		}
		if !isEnabledFlag(ib.Enable, true) {
			continue
		}

		ibCore := DetectInboundCore(proto, ib.Core)
		ss := inboundStreamMap(ib)
		hy := parseJSONOrMap(ss["hysteria"])
		routingViaXray := paramBool(hy, "routingViaXray") || paramBool(ss, "routing_via_xray")

		if (proto != "hysteria2" && ibCore == "xray") || (proto == "hysteria2" && routingViaXray) {
			plan.ActiveCores.Xray = true
		}
		if ibCore == "singbox" {
			plan.ActiveCores.Singbox = true
		}
		if proto == "hysteria2" && ibCore != "singbox" {
			plan.ActiveCores.Hysteria = true
			activeHysteriaRecords = append(activeHysteriaRecords, ib)
		}
	}

	if plan.ActiveCores.Xray {
		xrSnap := snap
		xrSnap.TargetCore = string(ast.CoreXray)
		cfg, err := CompilePanelServerConfig(xrSnap)
		if err != nil {
			plan.Warnings = append(plan.Warnings, "xray: "+err.Error())
		} else {
			plan.XrayConfigJSON = cfg
			plan.XrayConfigSHA256 = sha256HexString(cfg)
			plan.XrayAPIAddr = extractXrayAPIAddress(cfg)
		}
	}

	if plan.ActiveCores.Singbox {
		sbSnap := snap
		sbSnap.TargetCore = string(ast.CoreSingBox)
		cfg, err := CompilePanelServerConfig(sbSnap)
		if err != nil {
			plan.Warnings = append(plan.Warnings, "sing-box: "+err.Error())
		} else {
			plan.SingboxConfigJSON = cfg
			plan.SingboxSHA256 = sha256HexString(cfg)
		}
		if failoverMeta, fErr := ExtractSingBoxFailoverGroups(FailoverExtractRequest{
			CompiledConfigJSON: plan.SingboxConfigJSON,
			Outbounds:          snap.Outbounds,
		}); fErr == nil && failoverMeta != nil {
			plan.ClashAddr = failoverMeta.ClashAddr
			plan.ClashSecret = failoverMeta.ClashSecret
			plan.FailoverGroups = failoverMeta.Groups
		}
	}

	if plan.ActiveCores.Hysteria {
		for _, ib := range activeHysteriaRecords {
			ss := inboundStreamMap(ib)
			hy := parseJSONOrMap(ss["hysteria"])
			certMode := strings.ToLower(strings.TrimSpace(strVal(hy["certMode"])))
			if certMode == "" {
				certMode = "self"
			}
			certPath := strVal(hy["certPath"])
			keyPath := strVal(hy["keyPath"])
			needsSelfSigned := certMode == "self" && (certPath == "" || keyPath == "")

			activeClients := 0
			for _, c := range ib.Clients {
				if isEnabledFlag(c.Enable, true) {
					activeClients++
				}
			}
			tag := strings.TrimSpace(ib.Tag)
			if tag == "" {
				tag = fmt.Sprintf("inbound-%d", ib.ID)
			}

			ibPlan := HysteriaInboundPlan{
				InboundID:          ib.ID,
				Port:               ib.Port,
				Tag:                tag,
				AdminPort:          ib.AdminPort,
				CertMode:           certMode,
				CertPath:           certPath,
				KeyPath:            keyPath,
				NeedsSelfSigned:    needsSelfSigned,
				ActiveClientsCount: activeClients,
			}

			if activeClients > 0 {
				singleSnap := snap
				singleSnap.TargetCore = string(ast.CoreHysteria2)
				singleSnap.Inbounds = []PanelInboundRecord{ib}
				cfg, err := compileHysteriaSnapshot(singleSnap)
				if err != nil {
					plan.Warnings = append(plan.Warnings, fmt.Sprintf("hysteria2(%d): %v", ib.ID, err))
				} else {
					ibPlan.ConfigJSON = cfg
					ibPlan.ConfigSHA256 = sha256HexString(cfg)
					if ap := extractHysteriaAdminPort(cfg); ap > 0 {
						ibPlan.AdminPort = ap
					}
				}
			}

			plan.HysteriaInbounds = append(plan.HysteriaInbounds, ibPlan)
		}
	}

	return plan
}
