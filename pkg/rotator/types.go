package rotator

import "strings"

const DefaultTargetHost = "objects.githubusercontent.com"

var (
	// BlackListSources holds Tier 1 multi-protocol subscription URLs.
	BlackListSources = []string{
		"https://raw.githubusercontent.com/igareck/vpn-configs-for-russia/main/BLACK_SS%2BAll_RUS.txt",
		"https://raw.githubusercontent.com/igareck/vpn-configs-for-russia/main/BLACK_VLESS_RUS_mobile.txt",
		"https://raw.githubusercontent.com/igareck/vpn-configs-for-russia/main/BLACK_VLESS_RUS.txt",
	}
	// WhiteListSources holds Tier 2 VLESS Reality CIDR/SNI subscription URLs.
	WhiteListSources = []string{
		"https://raw.githubusercontent.com/igareck/vpn-configs-for-russia/main/Vless-Reality-White-Lists-Rus-Mobile.txt",
		"https://raw.githubusercontent.com/igareck/vpn-configs-for-russia/main/WHITE-CIDR-RU-checked.txt",
		"https://raw.githubusercontent.com/igareck/vpn-configs-for-russia/main/WHITE-SNI-RU-all.txt",
	}
	// Socks5FallbackSources holds Tier 3 open SOCKS5 proxy feeds.
	Socks5FallbackSources = []string{
		"https://raw.githubusercontent.com/TheSpeedX/SOCKS-List/master/socks5.txt",
		"https://api.proxyscrape.com/v2/?request=displayproxies&protocol=socks5&timeout=10000&country=all&ssl=all&anonymity=all",
	}
)

var allowedFailoverPrefixes = []string{
	"vless://", "ss://", "shadowsocks://", "trojan://", "hy2://", "hysteria2://", "socks5://", "socks://",
}

// StartRequest configures FindAndStart / StartNode rotator tunnel execution.
type StartRequest struct {
	NodeURI         string   `json:"nodeUri,omitempty"`
	BinDir          string   `json:"binDir"`
	CacheFile       string   `json:"cacheFile,omitempty"`
	WorkDir         string   `json:"workDir,omitempty"`
	Port            int      `json:"port,omitempty"`
	TargetHost      string   `json:"targetHost,omitempty"`
	ExcludeProxyURI string   `json:"excludeProxyUri,omitempty"`
	CustomSources   []string `json:"sources,omitempty"`
	ConfigJSON      string   `json:"configJson,omitempty"`
	EngineType      string   `json:"engineType,omitempty"`
}

// StatusResult represents the current state of the managed rotator tunnel.
type StatusResult struct {
	Success   bool    `json:"success"`
	Running   bool    `json:"running"`
	ProxyURL  string  `json:"proxyUrl,omitempty"`
	Engine    string  `json:"engine,omitempty"`
	Tier      string  `json:"tier,omitempty"`
	LatencyMs float64 `json:"latencyMs,omitempty"`
	Error     string  `json:"error,omitempty"`
}

// ProbeResult reports reachability through an existing proxy URI.
type ProbeResult struct {
	Success   bool    `json:"success"`
	ProxyURL  string  `json:"proxyUrl,omitempty"`
	LatencyMs float64 `json:"latencyMs"`
	Error     string  `json:"error,omitempty"`
}

func isAllowedFailoverURI(u string) bool {
	low := strings.ToLower(strings.TrimSpace(u))
	for _, p := range allowedFailoverPrefixes {
		if strings.HasPrefix(low, p) {
			return true
		}
	}
	return false
}
