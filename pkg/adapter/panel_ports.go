package adapter

import (
	"sort"
	"strconv"
	"strings"

	"github.com/blackalex1/sentinel-core/pkg/diagnostics"
	"github.com/blackalex1/sentinel-core/pkg/i18n"
)

// ValidateInboundRequest contains inbound configuration + DB context for port & semantic validation.
type ValidateInboundRequest struct {
	Remark           string               `json:"remark,omitempty"`
	Port             int                  `json:"port"`
	Protocol         string               `json:"protocol"`
	Core             string               `json:"core,omitempty"`
	Settings         interface{}          `json:"settings,omitempty"`
	StreamSettings   interface{}          `json:"streamSettings,omitempty"`
	Sniffing         interface{}          `json:"sniffing,omitempty"`
	ExcludeInboundID int                  `json:"excludeInboundId,omitempty"`
	ExistingInbounds []PanelInboundRecord `json:"existingInbounds,omitempty"`
	PanelPort        int                  `json:"panelPort,omitempty"`
	CheckOSBind      bool                 `json:"checkOsBind,omitempty"`
	RunCoreDryRun    bool                 `json:"runCoreDryRun,omitempty"`
	SingboxBinPath   string               `json:"singboxBinPath,omitempty"`
	HysteriaCertPath string               `json:"hysteriaCertPath,omitempty"`
	HysteriaKeyPath  string               `json:"hysteriaKeyPath,omitempty"`
	Lang             string               `json:"lang,omitempty"`
	SkipSemantics    bool                 `json:"skipSemantics,omitempty"`
	SkipPortCheck    bool                 `json:"skipPortCheck,omitempty"`
	StrictForm       bool                 `json:"strictForm,omitempty"`
}

// ValidateOutboundRequest contains outbound parameters for semantic validation.
type ValidateOutboundRequest struct {
	Remark         string                 `json:"remark,omitempty"`
	Tag            string                 `json:"tag,omitempty"`
	Protocol       string                 `json:"protocol"`
	Engine         string                 `json:"engine,omitempty"`
	Settings       interface{}            `json:"settings,omitempty"`
	StreamSettings interface{}            `json:"streamSettings,omitempty"`
	FlatValues     map[string]interface{} `json:"flatValues,omitempty"`
	Lang           string                 `json:"lang,omitempty"`
	StrictForm     bool                   `json:"strictForm,omitempty"`
}

// PickFreePortRequest provides occupied DB ports, panel port, and explicit exclusions for picking an available port.
type PickFreePortRequest struct {
	ExistingInbounds []PanelInboundRecord `json:"existingInbounds,omitempty"`
	PanelPort        int                  `json:"panelPort,omitempty"`
	ExcludePorts     []int                `json:"excludePorts,omitempty"`
}

// ValidationResult reports validation outcome plus optional UI field/tab hints.
type ValidationResult struct {
	Valid bool   `json:"valid"`
	Error string `json:"error,omitempty"`
	Field string `json:"field,omitempty"`
	Tab   string `json:"tab,omitempty"`
}

func failVal(msg, field, tab string) ValidationResult {
	return ValidationResult{Valid: false, Error: msg, Field: field, Tab: tab}
}

func tLang(lang, key string, args ...interface{}) string {
	clean := strings.TrimSpace(lang)
	if clean == "" {
		return i18n.TGlobal(key, args...)
	}
	return i18n.T(i18n.Locale(clean), key, args...)
}

// ParseHopPorts expands a Hysteria port-hopping specification (e.g., "30000-30010,35000") into port numbers.
func ParseHopPorts(hopStr string) []int {
	if strings.TrimSpace(hopStr) == "" {
		return nil
	}
	seen := map[int]bool{}
	var out []int
	for _, rawPart := range strings.Split(hopStr, ",") {
		part := strings.TrimSpace(rawPart)
		if part == "" {
			continue
		}
		if strings.Contains(part, "-") {
			bounds := strings.SplitN(part, "-", 2)
			start, err1 := strconv.Atoi(strings.TrimSpace(bounds[0]))
			end, err2 := strconv.Atoi(strings.TrimSpace(bounds[1]))
			if err1 == nil && err2 == nil && start >= 1 && start <= 65535 && end >= 1 && end <= 65535 && end >= start {
				limit := end
				if end-start >= 1000 {
					limit = start + 999
				}
				for p := start; p <= limit; p++ {
					if !seen[p] {
						seen[p] = true
						out = append(out, p)
					}
				}
			}
		} else if p, err := strconv.Atoi(part); err == nil && p >= 1 && p <= 65535 {
			if !seen[p] {
				seen[p] = true
				out = append(out, p)
			}
		}
	}
	sort.Ints(out)
	return out
}

func validatePortCollisions(req ValidateInboundRequest) ValidationResult {
	lang := req.Lang
	protoNorm := strings.ToLower(strings.TrimSpace(req.Protocol))
	if protoNorm == "tun" && req.Port == 0 {
		return ValidationResult{Valid: true}
	}
	if req.Port < 1 || req.Port > 65535 {
		return failVal(tLang(lang, "VAL_PORT_RANGE"), "inboundModal.port", "basic")
	}

	for _, ib := range req.ExistingInbounds {
		if req.ExcludeInboundID > 0 && ib.ID == req.ExcludeInboundID {
			continue
		}
		if ib.Port == req.Port {
			return failVal(
				tLang(lang, "VAL_PORT_IN_USE", req.Port, ib.Remark),
				"inboundModal.port", "basic",
			)
		}
	}

	if req.Port == 10085 {
		return failVal(tLang(lang, "VAL_PORT_10085_RESERVED"), "inboundModal.port", "basic")
	}
	if req.PanelPort > 0 && req.Port == req.PanelPort {
		return failVal(
			tLang(lang, "VAL_PORT_PANEL_OCCUPIED", req.Port),
			"inboundModal.port", "basic",
		)
	}

	for _, ib := range req.ExistingInbounds {
		if req.ExcludeInboundID > 0 && ib.ID == req.ExcludeInboundID {
			continue
		}
		if strings.ToLower(ib.Protocol) == "hysteria2" {
			ss := inboundStreamMap(ib)
			hy := parseJSONOrMap(ss["hysteria"])
			if paramBool(hy, "routingViaXray") && req.Port == 20000+ib.ID {
				return failVal(
					tLang(lang, "VAL_PORT_HY2_ROUTING_RESERVED", req.Port, ib.Remark),
					"inboundModal.port", "basic",
				)
			}
		}
	}

	ss := parseJSONOrMap(req.StreamSettings)
	newHopStr := ""
	if protoNorm == "hysteria2" {
		newHopStr = strVal(parseJSONOrMap(ss["hysteria"])["hop"])
	}
	newHopPorts := ParseHopPorts(newHopStr)
	newHopSet := map[int]bool{}
	for _, p := range newHopPorts {
		newHopSet[p] = true
	}

	for _, ib := range req.ExistingInbounds {
		if req.ExcludeInboundID > 0 && ib.ID == req.ExcludeInboundID {
			continue
		}
		if strings.ToLower(ib.Protocol) != "hysteria2" {
			continue
		}
		ibSS := inboundStreamMap(ib)
		ibHopPorts := ParseHopPorts(strVal(parseJSONOrMap(ibSS["hysteria"])["hop"]))
		ibHopSet := map[int]bool{}
		for _, hp := range ibHopPorts {
			ibHopSet[hp] = true
		}
		if ibHopSet[req.Port] {
			return failVal(
				tLang(lang, "VAL_PORT_HOP_OVERLAP_INBOUND", req.Port, ib.Remark),
				"inboundModal.port", "basic",
			)
		}
		if newHopSet[ib.Port] {
			return failVal(
				tLang(lang, "VAL_HOP_PORT_IN_USE", ib.Port, ib.Remark),
				`[data-target-field="streamSettings.hysteria.hop"]`, "stream",
			)
		}
		for _, hp := range newHopPorts {
			if ibHopSet[hp] {
				return failVal(
					tLang(lang, "VAL_HOP_PORT_OVERLAP", hp, ib.Remark),
					`[data-target-field="streamSettings.hysteria.hop"]`, "stream",
				)
			}
		}
	}

	if newHopSet[10085] {
		return failVal(tLang(lang, "VAL_HOP_PORT_10085"), `[data-target-field="streamSettings.hysteria.hop"]`, "stream")
	}
	if req.PanelPort > 0 && newHopSet[req.PanelPort] {
		return failVal(
			tLang(lang, "VAL_HOP_PORT_PANEL", req.PanelPort),
			`[data-target-field="streamSettings.hysteria.hop"]`, "stream",
		)
	}

	if req.CheckOSBind {
		currentPorts := map[int]bool{}
		if req.ExcludeInboundID > 0 {
			for _, ib := range req.ExistingInbounds {
				if ib.ID == req.ExcludeInboundID {
					currentPorts[ib.Port] = true
					ibSS := inboundStreamMap(ib)
					hy := parseJSONOrMap(ibSS["hysteria"])
					for _, hp := range ParseHopPorts(strVal(hy["hop"])) {
						currentPorts[hp] = true
					}
					if paramBool(hy, "routingViaXray") {
						currentPorts[20000+ib.ID] = true
					}
					break
				}
			}
		}

		isUDPOnly := protoNorm == "hysteria2" || protoNorm == "hysteria1" || protoNorm == "hysteria" ||
			protoNorm == "tuic" || protoNorm == "masque" || protoNorm == "wireguard" || protoNorm == "wg"

		if !currentPorts[req.Port] {
			if errMsg := diagnostics.CheckPortBind(req.Port, isUDPOnly, lang, false); errMsg != "" {
				return failVal(errMsg, "inboundModal.port", "basic")
			}
		}
		for _, hp := range newHopPorts {
			if currentPorts[hp] {
				continue
			}
			if errMsg := diagnostics.CheckPortBind(hp, true, lang, true); errMsg != "" {
				return failVal(errMsg, `[data-target-field="streamSettings.hysteria.hop"]`, "stream")
			}
		}
	}

	return ValidationResult{Valid: true}
}

// PickFreePort returns an available TCP/UDP port avoiding existing inbound ports, hop ranges, and panel port.
func PickFreePort(req PickFreePortRequest) (int, error) {
	used := map[int]bool{}
	if req.PanelPort > 0 {
		used[req.PanelPort] = true
	}
	for _, p := range req.ExcludePorts {
		if p > 0 {
			used[p] = true
		}
	}
	for _, ib := range req.ExistingInbounds {
		if ib.Port > 0 {
			used[ib.Port] = true
		}
		ss := inboundStreamMap(ib)
		hy := parseJSONOrMap(ss["hysteria"])
		for _, hp := range ParseHopPorts(strVal(hy["hop"])) {
			used[hp] = true
		}
		if strings.ToLower(ib.Protocol) == "hysteria2" && paramBool(hy, "routingViaXray") {
			used[20000+ib.ID] = true
		}
	}
	return diagnostics.PickFreePort(used)
}
