package adapter

import (
	"encoding/json"
	"fmt"
	"regexp"
	"strings"

	"github.com/blackalex1/sentinel-core/pkg/ast"
)

var hySocksTagRe = regexp.MustCompile(`^inbound-\d+-socks$`)

// PanelClientRecord mirrors a DB client row joined to an inbound.
type PanelClientRecord struct {
	ID              interface{} `json:"id,omitempty"`
	Email           string      `json:"email"`
	ClientUUIDOrPwd string      `json:"client_uuid_or_pwd,omitempty"`
	Password        string      `json:"password,omitempty"`
	Flow            string      `json:"flow,omitempty"`
	Enable          interface{} `json:"enable,omitempty"`
	AllowedIPs      string      `json:"allowed_ips,omitempty"`
}

// PanelInboundRecord mirrors a DB inbound row or inline Hysteria builder inbound spec.
type PanelInboundRecord struct {
	ID             int                    `json:"id"`
	Port           int                    `json:"port"`
	Protocol       string                 `json:"protocol"`
	Tag            string                 `json:"tag,omitempty"`
	Remark         string                 `json:"remark,omitempty"`
	Core           string                 `json:"core,omitempty"`
	Enable         interface{}            `json:"enable,omitempty"`
	ListenAddress  string                 `json:"listenAddress,omitempty"`
	Settings       interface{}            `json:"settings,omitempty"`
	StreamSettings interface{}            `json:"stream_settings,omitempty"`
	StreamCamel    interface{}            `json:"streamSettings,omitempty"`
	Sniffing       interface{}            `json:"sniffing,omitempty"`
	Clients        []PanelClientRecord    `json:"clients,omitempty"`
	AdminPort      int                    `json:"adminPort,omitempty"`
	Extra          map[string]interface{} `json:"extra,omitempty"`
}

// PanelOutboundRecord mirrors a DB outbound row.
type PanelOutboundRecord struct {
	ID             int         `json:"id,omitempty"`
	Remark         string      `json:"remark,omitempty"`
	Protocol       string      `json:"protocol"`
	Tag            string      `json:"tag"`
	Enable         interface{} `json:"enable,omitempty"`
	Settings       interface{} `json:"settings,omitempty"`
	StreamSettings interface{} `json:"stream_settings,omitempty"`
	StreamCamel    interface{} `json:"streamSettings,omitempty"`
}

// PanelRoutingRule mirrors a DB routing rule row.
type PanelRoutingRule struct {
	ID          int         `json:"id,omitempty"`
	Remark      string      `json:"remark,omitempty"`
	OutboundTag string      `json:"outbound_tag,omitempty"`
	OutboundAlt string      `json:"outboundTag,omitempty"`
	Domains     interface{} `json:"domains,omitempty"`
	IPs         interface{} `json:"ips,omitempty"`
	IP          interface{} `json:"ip,omitempty"`
	Protocols   interface{} `json:"protocols,omitempty"`
	Ports       interface{} `json:"ports,omitempty"`
	Users       interface{} `json:"users,omitempty"`
	InboundTags interface{} `json:"inbound_tags,omitempty"`
	InboundAlt  interface{} `json:"inboundTags,omitempty"`
	IPVersion   int         `json:"ip_version,omitempty"`
	IPVerCamel  int         `json:"ipVersion,omitempty"`
	Enable      interface{} `json:"enable,omitempty"`
	SortOrder   int         `json:"sort_order,omitempty"`
	SortCamel   int         `json:"sortOrder,omitempty"`
}

// PanelSnapshot supplies full DB state and panel configuration for server config compilation.
type PanelSnapshot struct {
	TargetCore        string                `json:"targetCore"`
	StrictMode        bool                  `json:"strictMode,omitempty"`
	Inbounds          []PanelInboundRecord  `json:"inbounds"`
	Outbounds         []PanelOutboundRecord `json:"outbounds,omitempty"`
	RoutingRules      []PanelRoutingRule    `json:"routingRules,omitempty"`
	Settings          PanelSettings         `json:"settings"`
	OverrideDNSSpec   *ast.DNSSpec          `json:"overrideDnsSpec,omitempty"`
	OverrideAdminPort int                   `json:"overrideAdminPort,omitempty"`
}

// FailoverGroup mirrors strict-priority Sing-Box failover group metadata expected by the supervisor.
type FailoverGroup struct {
	Tag           string   `json:"tag"`
	Primary       string   `json:"primary"`
	Outbounds     []string `json:"outbounds"`
	ProbeURL      string   `json:"probeUrl"`
	ProbeInterval int      `json:"probeInterval"`
	Strategy      string   `json:"strategy"`
}

// FailoverExtractRequest asks sentinel-core to extract Clash API metadata and priority failover groups.
type FailoverExtractRequest struct {
	Outbounds          []PanelOutboundRecord `json:"outbounds"`
	CompiledConfigJSON string                `json:"compiledConfigJson,omitempty"`
}

// FailoverExtractResponse contains extracted Clash API controller details and failover groups.
type FailoverExtractResponse struct {
	ClashAddr   string          `json:"clashAddr"`
	ClashSecret string          `json:"clashSecret"`
	Groups      []FailoverGroup `json:"groups"`
}

func buildActiveHysteriaSocksBridgesSpec(inbounds []PanelInboundRecord) []ast.ServerInboundSpec {
	var bridges []ast.ServerInboundSpec
	for _, ib := range inbounds {
		if !isEnabledFlag(ib.Enable, true) || strings.ToLower(strings.TrimSpace(ib.Protocol)) != "hysteria2" {
			continue
		}
		ss := inboundStreamMap(ib)
		hysConf := parseJSONOrMap(ss["hysteria"])
		if !paramBool(hysConf, "routingViaXray") && !paramBool(ss, "routing_via_xray") {
			continue
		}
		socksUser := strVal(hysConf["socksUsername"])
		socksPass := strVal(hysConf["socksPassword"])
		authMode := "noauth"
		var accounts []interface{}
		if socksUser != "" {
			authMode = "password"
			accounts = []interface{}{map[string]interface{}{"user": socksUser, "pass": socksPass}}
		}
		bridges = append(bridges, ast.ServerInboundSpec{
			Tag:           fmt.Sprintf("inbound-%d-socks", ib.ID),
			Port:          20000 + ib.ID,
			Protocol:      "socks",
			ListenAddress: "127.0.0.1",
			Sniffing: map[string]interface{}{
				"enabled":      true,
				"destOverride": []interface{}{"http", "tls", "quic"},
				"routeOnly":    false,
			},
			RawSettings: map[string]interface{}{
				"udp":       true,
				"userLevel": 99,
				"auth":      authMode,
				"accounts":  accounts,
			},
		})
	}
	return bridges
}

// SyncCustomXrayHysteriaBridges updates panel-managed inbound-<id>-socks bridges inside custom xray.json.
func SyncCustomXrayHysteriaBridges(rawXrayJSON string, inbounds []PanelInboundRecord) (string, bool, error) {
	if strings.TrimSpace(rawXrayJSON) == "" {
		return rawXrayJSON, false, nil
	}
	var cfg map[string]interface{}
	if err := json.Unmarshal([]byte(rawXrayJSON), &cfg); err != nil {
		return "", false, fmt.Errorf("invalid custom Xray JSON: %w", err)
	}
	if cfg == nil {
		return rawXrayJSON, false, nil
	}

	var existing []interface{}
	if rawList, ok := cfg["inbounds"].([]interface{}); ok {
		existing = rawList
	}
	var kept []map[string]interface{}
	for _, item := range existing {
		m, ok := item.(map[string]interface{})
		if !ok {
			continue
		}
		if hySocksTagRe.MatchString(strVal(m["tag"])) {
			continue
		}
		kept = append(kept, m)
	}

	bridges := buildActiveHysteriaSocksBridgesSpec(inbounds)
	var updated []map[string]interface{}
	updated = append(updated, kept...)
	for _, b := range bridges {
		updated = append(updated, map[string]interface{}{
			"tag":      b.Tag,
			"port":     b.Port,
			"listen":   b.ListenAddress,
			"protocol": b.Protocol,
			"sniffing": b.Sniffing,
			"settings": b.RawSettings,
		})
	}

	prevBytes, _ := json.Marshal(existing)
	nextBytes, _ := json.Marshal(updated)
	if string(prevBytes) == string(nextBytes) {
		return rawXrayJSON, false, nil
	}

	cfg["inbounds"] = updated
	outBytes, err := json.MarshalIndent(cfg, "", "  ")
	if err != nil {
		return "", false, err
	}
	return string(outBytes), true, nil
}

// ExtractSingBoxFailoverGroups extracts Clash API credentials and priority failover groups from DB outbounds.
func ExtractSingBoxFailoverGroups(req FailoverExtractRequest) (*FailoverExtractResponse, error) {
	res := &FailoverExtractResponse{
		ClashAddr: "127.0.0.1:9090",
		Groups:    []FailoverGroup{},
	}

	if strings.TrimSpace(req.CompiledConfigJSON) != "" {
		var cfg map[string]interface{}
		if json.Unmarshal([]byte(req.CompiledConfigJSON), &cfg) == nil && cfg != nil {
			exp := parseJSONOrMap(cfg["experimental"])
			ca := parseJSONOrMap(exp["clash_api"])
			if addr := strVal(ca["external_controller"]); addr != "" {
				res.ClashAddr = addr
			}
			if sec := strVal(ca["secret"]); sec != "" {
				res.ClashSecret = sec
			}
		}
	}

	for _, ob := range req.Outbounds {
		if !isEnabledFlag(ob.Enable, true) {
			continue
		}
		tag := strings.TrimSpace(ob.Tag)
		if tag == "" {
			continue
		}
		st := parseJSONOrMap(ob.Settings)
		strat := strings.ToLower(strVal(st["fallback_strategy"]))
		if strat != "" && strat != "priority" && strat != "primary" && strat != "fallback" {
			continue
		}
		var backups []string
		seen := map[string]bool{tag: true}
		for _, b := range parseALPNList(st["backup_outbounds"]) {
			if b != "" && !seen[b] {
				seen[b] = true
				backups = append(backups, b)
			}
		}
		if fb := strVal(st["fallback_outbound"]); fb != "" && !seen[fb] {
			backups = append(backups, fb)
		}
		if len(backups) == 0 {
			continue
		}
		probeURL := strVal(st["health_check_url"])
		if probeURL == "" {
			probeURL = "https://www.gstatic.com/generate_204"
		}
		probeInt := paramInt(st, "health_check_interval")
		if probeInt == 0 {
			probeInt = 30
		} else if probeInt < 5 {
			probeInt = 5
		}
		primary := tag + "-primary"
		obsList := append([]string{primary}, backups...)
		res.Groups = append(res.Groups, FailoverGroup{
			Tag:           tag,
			Primary:       primary,
			Outbounds:     obsList,
			ProbeURL:      probeURL,
			ProbeInterval: probeInt,
			Strategy:      "priority",
		})
	}

	return res, nil
}
