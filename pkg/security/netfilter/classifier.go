package netfilter

import (
	"slices"
	"strings"

	"github.com/blackalex1/sentinel-core/pkg/i18n"
)

// ThreatLevel defines the severity level of a classified network event.
type ThreatLevel string

const (
	LevelInfo     ThreatLevel = "INFO"
	LevelWarning  ThreatLevel = "WARNING"
	LevelCritical ThreatLevel = "CRITICAL"
)

// ClassifierPolicy defines configuration parameters for classifying netfilter traffic.
type ClassifierPolicy struct {
	VPNVMID                    int      `json:"vpn_vmid"`
	VPNVMIDs                   []int    `json:"vpn_vmids,omitempty"`
	TrustedAdminIPs            []string `json:"trusted_admin_ips,omitempty"`
	ProxmoxHost                string   `json:"proxmox_host,omitempty"`
	SensitivePorts             []int    `json:"sensitive_ports,omitempty"`
	WhitelistPorts             []int    `json:"whitelist_ports,omitempty"`
	VPNPorts                   []int    `json:"vpn_ports,omitempty"`
	LXCWhitelistVMIDs          []int    `json:"lxc_whitelist_vmids,omitempty"`
	AlertVPNClientUnusualPorts bool     `json:"alert_vpn_client_unusual_ports"`
}

// ClassificationResult contains the severity verdict and descriptive texts.
type ClassificationResult struct {
	RiskLevel   ThreatLevel `json:"risk_level"`
	Label       string      `json:"label"`
	Description string      `json:"description"`
}

// DefaultClassifierPolicy returns sensible defaults for connection classification.
func DefaultClassifierPolicy() ClassifierPolicy {
	return ClassifierPolicy{
		VPNVMID:                    100,
		SensitivePorts:             []int{22, 23, 3389, 3306, 5432, 27017, 6379, 8006, 9200, 2375},
		WhitelistPorts:             []int{80, 443, 53, 123, 8080, 8443},
		VPNPorts:                   []int{443, 8443, 2083, 2087, 2096, 80},
		AlertVPNClientUnusualPorts: false,
	}
}

func containsIgnoreCase(slice []string, val string) bool {
	return slices.ContainsFunc(slice, func(s string) bool { return strings.EqualFold(s, val) })
}

func isVPNVMID(vmid int, policy ClassifierPolicy) bool {
	if vmid > 0 && vmid == policy.VPNVMID {
		return true
	}
	return slices.Contains(policy.VPNVMIDs, vmid)
}

func verdict(loc i18n.Locale, level ThreatLevel, labelKey string, labelArgs []interface{}, descKey string, descArgs []interface{}) ClassificationResult {
	return ClassificationResult{
		RiskLevel:   level,
		Label:       i18n.T(loc, labelKey, labelArgs...),
		Description: i18n.T(loc, descKey, descArgs...),
	}
}

// ClassifyConnection analyzes an IptablesEvent against policy rules and returns a structured risk verdict.
func ClassifyConnection(event IptablesEvent, policy ClassifierPolicy, lang string) ClassificationResult {
	clean := strings.TrimSpace(lang)
	loc := i18n.GetLocale()
	if clean != "" {
		loc = i18n.Locale(clean)
	}

	sensitivePorts := policy.SensitivePorts
	if len(sensitivePorts) == 0 {
		sensitivePorts = []int{22, 23, 3389, 3306, 5432, 27017, 6379, 8006}
	}
	whitelistPorts := policy.WhitelistPorts
	if len(whitelistPorts) == 0 {
		whitelistPorts = []int{80, 443, 53, 123}
	}
	vpnPorts := policy.VPNPorts
	if len(vpnPorts) == 0 {
		vpnPorts = []int{443, 8443, 2083, 2087, 2096}
	}

	if event.SourceScope == "vps" || strings.Contains(event.RawLine, "REMOTE_CONN:") || strings.Contains(event.RawLine, "REMOTE_CONN_OUT:") {
		return classifyVPSTraffic(event, policy, sensitivePorts, whitelistPorts, vpnPorts, loc)
	}
	if event.VMID == 0 {
		return classifyHostTraffic(event, policy, sensitivePorts, loc)
	}
	if isVPNVMID(event.VMID, policy) {
		return classifyVPNTraffic(event, policy, sensitivePorts, whitelistPorts, vpnPorts, loc)
	}
	return classifyLXCTraffic(event, policy, sensitivePorts, whitelistPorts, loc)
}

func classifyHostTraffic(event IptablesEvent, policy ClassifierPolicy, sensitivePorts []int, loc i18n.Locale) ClassificationResult {
	src, dst, dpt := event.Src, event.Dst, event.DPT
	if event.Direction == "IN" && (dpt == 22 || dpt == 8006 || slices.Contains(sensitivePorts, dpt)) {
		if containsIgnoreCase(policy.TrustedAdminIPs, src) || src == dst || src == "127.0.0.1" || src == "::1" || src == "localhost" {
			return verdict(loc, LevelInfo, "NF_HOST_TRUSTED_LBL", []interface{}{dpt}, "NF_HOST_TRUSTED_DESC", []interface{}{src})
		}
		if !IsPrivateIP(src) {
			return verdict(loc, LevelCritical, "NF_HOST_INET_LBL", []interface{}{dpt}, "NF_HOST_INET_DESC", []interface{}{src})
		}
		return verdict(loc, LevelWarning, "NF_HOST_SUSPICIOUS_LBL", []interface{}{dpt}, "NF_HOST_SUSPICIOUS_DESC", []interface{}{src, dpt})
	}

	if event.Direction == "OUT" && slices.Contains(sensitivePorts, dpt) {
		proxmoxIP := "127.0.0.1"
		if policy.ProxmoxHost != "" {
			if pIP := strings.Split(policy.ProxmoxHost, ":")[0]; pIP != "" {
				proxmoxIP = pIP
			}
		}
		if dst == proxmoxIP || dst == "127.0.0.1" || dst == "::1" || dst == "localhost" || dst == src {
			return verdict(loc, LevelInfo, "NF_HOST_OUT_LOCAL_LBL", []interface{}{dpt}, "NF_HOST_OUT_LOCAL_DESC", []interface{}{dpt})
		}
		return verdict(loc, LevelCritical, "NF_HOST_OUT_SENS_LBL", []interface{}{dpt}, "NF_HOST_OUT_SENS_DESC", []interface{}{dpt, dst})
	}

	return verdict(loc, LevelInfo, "NF_HOST_TRAFFIC_LBL", nil, "NF_HOST_TRAFFIC_DESC", []interface{}{dpt})
}

func classifyVPSTraffic(event IptablesEvent, policy ClassifierPolicy, sensitivePorts, whitelistPorts, vpnPorts []int, loc i18n.Locale) ClassificationResult {
	src, dst, dpt := event.Src, event.Dst, event.DPT
	isSensitive := slices.Contains(sensitivePorts, dpt)
	isWhitelisted := slices.Contains(whitelistPorts, dpt) || slices.Contains(vpnPorts, dpt) || dpt == 80 || dpt == 443 || dpt == 53 || dpt == 123

	if event.Direction == "IN" {
		if isSensitive {
			if containsIgnoreCase(policy.TrustedAdminIPs, src) || src == dst || src == "127.0.0.1" || src == "::1" || src == "localhost" {
				return verdict(loc, LevelInfo, "NF_HOST_TRUSTED_LBL", []interface{}{dpt}, "NF_HOST_TRUSTED_DESC", []interface{}{src})
			}
			if !IsPrivateIP(src) {
				return verdict(loc, LevelCritical, "NF_HOST_INET_LBL", []interface{}{dpt}, "NF_HOST_INET_DESC", []interface{}{src})
			}
			return verdict(loc, LevelWarning, "NF_HOST_SUSPICIOUS_LBL", []interface{}{dpt}, "NF_HOST_SUSPICIOUS_DESC", []interface{}{src, dpt})
		}
		return verdict(loc, LevelInfo, "NF_HOST_TRAFFIC_LBL", nil, "NF_HOST_TRAFFIC_DESC", []interface{}{dpt})
	}

	if event.Direction == "OUT" {
		if isSensitive {
			if dst == "127.0.0.1" || dst == "::1" || dst == "localhost" || dst == src {
				return verdict(loc, LevelInfo, "NF_HOST_OUT_LOCAL_LBL", []interface{}{dpt}, "NF_HOST_OUT_LOCAL_DESC", []interface{}{dpt})
			}
			return verdict(loc, LevelCritical, "NF_HOST_OUT_SENS_LBL", []interface{}{dpt}, "NF_HOST_OUT_SENS_DESC", []interface{}{dpt, dst})
		}
		if isWhitelisted {
			return verdict(loc, LevelInfo, "NF_LXC_OUT_SAFE_LBL", nil, "NF_LXC_OUT_SAFE_DESC", []interface{}{dpt})
		}
		if !IsPrivateIP(dst) {
			return verdict(loc, LevelWarning, "NF_LXC_OUT_UNUSUAL_LBL", []interface{}{dpt}, "NF_LXC_OUT_UNUSUAL_DESC", []interface{}{dpt})
		}
		return verdict(loc, LevelInfo, "NF_LXC_OUT_LOCAL_LBL", nil, "NF_LXC_OUT_LOCAL_DESC", []interface{}{dpt})
	}

	return verdict(loc, LevelInfo, "NF_UNKNOWN_LBL", nil, "NF_UNKNOWN_DESC", nil)
}

func classifyVPNTraffic(event IptablesEvent, policy ClassifierPolicy, sensitivePorts, whitelistPorts, vpnPorts []int, loc i18n.Locale) ClassificationResult {
	src, dst, dpt := event.Src, event.Dst, event.DPT
	if event.Direction == "IN" {
		if slices.Contains(vpnPorts, dpt) {
			return verdict(loc, LevelInfo, "NF_VPN_IN_CLIENT_LBL", nil, "NF_VPN_IN_CLIENT_DESC", nil)
		}
		if dpt == 22 {
			if !IsPrivateIP(src) {
				return verdict(loc, LevelCritical, "NF_VPN_SSH_INET_LBL", nil, "NF_VPN_SSH_INET_DESC", nil)
			}
			return verdict(loc, LevelWarning, "NF_VPN_SSH_LOCAL_LBL", nil, "NF_VPN_SSH_LOCAL_DESC", nil)
		}
		if slices.Contains(sensitivePorts, dpt) {
			if !IsPrivateIP(src) {
				return verdict(loc, LevelCritical, "NF_VPN_SENS_INET_LBL", []interface{}{dpt}, "NF_VPN_SENS_INET_DESC", []interface{}{dpt})
			}
			return verdict(loc, LevelWarning, "NF_VPN_SENS_LOCAL_LBL", []interface{}{dpt}, "NF_VPN_SENS_LOCAL_DESC", []interface{}{dpt})
		}
		return verdict(loc, LevelInfo, "NF_VPN_IN_TRAFFIC_LBL", nil, "NF_VPN_IN_TRAFFIC_DESC", []interface{}{dpt})
	}

	if event.Direction == "OUT" {
		isSensitive := slices.Contains(sensitivePorts, dpt)
		isWhitelisted := slices.Contains(whitelistPorts, dpt) || dpt == 80 || dpt == 443 || dpt == 53 || dpt == 123
		if event.IsLocalProcess {
			if isWhitelisted {
				return verdict(loc, LevelInfo, "NF_VPN_PROC_SAFE_LBL", nil, "NF_VPN_PROC_SAFE_DESC", []interface{}{dpt})
			}
			if isSensitive {
				return verdict(loc, LevelCritical, "NF_VPN_PROC_SENS_LBL", []interface{}{dpt}, "NF_VPN_PROC_SENS_DESC", []interface{}{dpt, dst})
			}
			return verdict(loc, LevelWarning, "NF_VPN_PROC_UNUSUAL_LBL", []interface{}{dpt}, "NF_VPN_PROC_UNUSUAL_DESC", []interface{}{dpt, dst})
		}

		if isWhitelisted {
			return verdict(loc, LevelInfo, "NF_VPN_TRANSIT_SAFE_LBL", nil, "NF_VPN_TRANSIT_SAFE_DESC", []interface{}{dpt})
		}
		if isSensitive {
			return verdict(loc, LevelCritical, "NF_VPN_CLIENT_SENS_LBL", []interface{}{dpt}, "NF_VPN_CLIENT_SENS_DESC", []interface{}{dpt, dst})
		}
		if IsPrivateIP(dst) {
			return verdict(loc, LevelInfo, "NF_VPN_TRANSIT_LOCAL_LBL", nil, "NF_VPN_TRANSIT_LOCAL_DESC", []interface{}{dpt})
		}
		riskLvl := LevelInfo
		prefix := ""
		if policy.AlertVPNClientUnusualPorts {
			riskLvl = LevelWarning
			prefix = "⚠️ "
		}
		return verdict(loc, riskLvl, "NF_VPN_CLIENT_UNUSUAL_LBL", []interface{}{prefix, dpt}, "NF_VPN_CLIENT_UNUSUAL_DESC", []interface{}{dpt, dst})
	}

	return verdict(loc, LevelInfo, "NF_UNKNOWN_LBL", nil, "NF_UNKNOWN_DESC", nil)
}

func classifyLXCTraffic(event IptablesEvent, policy ClassifierPolicy, sensitivePorts, whitelistPorts []int, loc i18n.Locale) ClassificationResult {
	vmid, src, dst, dpt := event.VMID, event.Src, event.Dst, event.DPT
	isSrcPrivate := IsPrivateIP(src)
	isDstPrivate := IsPrivateIP(dst)
	isSensitive := slices.Contains(sensitivePorts, dpt)
	isWhitelisted := slices.Contains(whitelistPorts, dpt)

	if event.Direction == "IN" {
		if isSensitive {
			if !isSrcPrivate {
				return verdict(loc, LevelCritical, "NF_LXC_IN_SENS_INET_LBL", []interface{}{dpt}, "NF_LXC_IN_SENS_INET_DESC", []interface{}{dpt, src})
			}
			return verdict(loc, LevelWarning, "NF_LXC_IN_SENS_LOCAL_LBL", []interface{}{dpt}, "NF_LXC_IN_SENS_LOCAL_DESC", []interface{}{dpt, src})
		}
		if isWhitelisted || dpt == 80 || dpt == 443 || dpt == 8080 {
			return verdict(loc, LevelInfo, "NF_LXC_IN_SAFE_LBL", nil, "NF_LXC_IN_SAFE_DESC", []interface{}{dpt})
		}
		return verdict(loc, LevelInfo, "NF_LXC_IN_NORMAL_LBL", nil, "NF_LXC_IN_NORMAL_DESC", []interface{}{dpt})
	}

	if event.Direction == "OUT" {
		if slices.Contains(policy.LXCWhitelistVMIDs, vmid) {
			return verdict(loc, LevelInfo, "NF_LXC_TRUSTED_OUT_LBL", nil, "NF_LXC_TRUSTED_OUT_DESC", []interface{}{vmid, dpt})
		}
		if isSensitive {
			return verdict(loc, LevelWarning, "NF_LXC_OUT_SENS_LBL", []interface{}{dpt}, "NF_LXC_OUT_SENS_DESC", []interface{}{dpt})
		}
		if isWhitelisted || dpt == 80 || dpt == 443 || dpt == 53 || dpt == 123 {
			return verdict(loc, LevelInfo, "NF_LXC_OUT_SAFE_LBL", nil, "NF_LXC_OUT_SAFE_DESC", []interface{}{dpt})
		}
		if !isDstPrivate {
			return verdict(loc, LevelWarning, "NF_LXC_OUT_UNUSUAL_LBL", []interface{}{dpt}, "NF_LXC_OUT_UNUSUAL_DESC", []interface{}{dpt})
		}
		return verdict(loc, LevelInfo, "NF_LXC_OUT_LOCAL_LBL", nil, "NF_LXC_OUT_LOCAL_DESC", []interface{}{dpt})
	}

	return verdict(loc, LevelInfo, "NF_UNKNOWN_LBL", nil, "NF_UNKNOWN_DESC", nil)
}
