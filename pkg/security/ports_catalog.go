package security

import (
	"strings"

	"github.com/blackalex1/sentinel-core/pkg/i18n"
)

// PortShieldItem represents a sensitive network port definition with threat metadata.
type PortShieldItem struct {
	Port       int    `json:"port"`
	Protocol   string `json:"protocol"`    // "TCP", "UDP", "TCP/UDP"
	Name       string `json:"name"`        // Name in requested language
	ThreatRisk string `json:"threat_risk"` // Description of risk / exploits in requested language
	Severity   string `json:"severity"`    // "critical", "high", "medium"
	DefaultOn  bool   `json:"default_on"`  // Recommended default shielding state
	Category   string `json:"category"`    // "remote_access", "file_sharing", "network_discovery", "rpc"
}

var defaultPortCatalog = []struct {
	Port      int
	Protocol  string
	NameKey   string
	RiskKey   string
	Severity  string
	DefaultOn bool
	Category  string
}{
	{445, "TCP", "SEC_PORT_445_NAME", "SEC_PORT_445_RISK", "critical", false, "file_sharing"},
	{135, "TCP", "SEC_PORT_135_NAME", "SEC_PORT_135_RISK", "critical", false, "rpc"},
	{139, "TCP", "SEC_PORT_139_NAME", "SEC_PORT_139_RISK", "high", false, "file_sharing"},
	{3389, "TCP/UDP", "SEC_PORT_3389_NAME", "SEC_PORT_3389_RISK", "critical", false, "remote_access"},
	{22, "TCP", "SEC_PORT_22_NAME", "SEC_PORT_22_RISK", "high", false, "remote_access"},
	{23, "TCP", "SEC_PORT_23_NAME", "SEC_PORT_23_RISK", "high", false, "remote_access"},
	{5353, "UDP", "SEC_PORT_5353_NAME", "SEC_PORT_5353_RISK", "medium", false, "network_discovery"},
	{5900, "TCP", "SEC_PORT_5900_NAME", "SEC_PORT_5900_RISK", "high", false, "remote_access"},
	{5355, "UDP", "SEC_PORT_5355_NAME", "SEC_PORT_5355_RISK", "high", false, "network_discovery"},
}

// GetPortShieldCatalog returns the localized catalog of sensitive ports.
func GetPortShieldCatalog(lang string) []PortShieldItem {
	loc := i18n.Locale(strings.ToLower(strings.TrimSpace(lang)))
	if loc == "" {
		loc = i18n.GetLocale()
	}
	items := make([]PortShieldItem, len(defaultPortCatalog))
	for i, c := range defaultPortCatalog {
		items[i] = PortShieldItem{
			Port:       c.Port,
			Protocol:   c.Protocol,
			Name:       i18n.T(loc, c.NameKey),
			ThreatRisk: i18n.T(loc, c.RiskKey),
			Severity:   c.Severity,
			DefaultOn:  c.DefaultOn,
			Category:   c.Category,
		}
	}
	return items
}
