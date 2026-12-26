package ast

// InboundMode defines the inbound operational mode
type InboundMode string

const (
	InboundModeDesktopTun  InboundMode = "desktop_tun"  // Windows Wintun VPN Adapter
	InboundModeMobileVpn   InboundMode = "mobile_vpn"   // Android VpnService Loopback
	InboundModeSystemProxy InboundMode = "system_proxy" // SOCKS5 + HTTP Local Proxy
	InboundModeServer      InboundMode = "server"       // Server Multi-Client Inbound
)

// ClientInboundSpec holds local inbound ports and TUN interface configuration
type ClientInboundSpec struct {
	Mode          InboundMode `json:"mode"`
	SocksPort     int         `json:"socksPort"`
	HTTPPort      int         `json:"httpPort"`
	ListenAddress string      `json:"listenAddress"` // e.g. "127.0.0.1" or "0.0.0.0"

	// SOCKS5 Authentication (for mobile loopback leak protection) & Sniffing
	AuthEnabled       bool     `json:"authEnabled,omitempty"`
	AuthUsername      string   `json:"authUsername,omitempty"`
	AuthPassword      string   `json:"authPassword,omitempty"`
	SniffingDisabled  bool     `json:"sniffingDisabled,omitempty"`
	SniffDestOverride []string `json:"sniffDestOverride,omitempty"`
	SniffRouteOnly    *bool    `json:"sniffRouteOnly,omitempty"`

	// TUN Settings
	TunInterfaceName string   `json:"tunInterfaceName,omitempty"` // e.g. "sentinel-tun"
	TunStack         string   `json:"tunStack,omitempty"`         // "mixed", "gvisor", "system"
	MTU              int      `json:"mtu,omitempty"`
	StrictRoute      bool     `json:"strictRoute,omitempty"`
	AutoRoute        bool     `json:"autoRoute,omitempty"`
	EndpointIP       string   `json:"endpointIp,omitempty"` // e.g. "172.19.0.1/30"
	Inet4Address     string   `json:"inet4Address,omitempty"`
	Inet6Address     string   `json:"inet6Address,omitempty"`
	DirectInterface  string   `json:"directInterface,omitempty"`
	DirectSendThrough string  `json:"directSendThrough,omitempty"`
	IncludePackages  []string `json:"includePackages,omitempty"`
	ExcludePackages  []string `json:"excludePackages,omitempty"`

	// LAN / Hotspot Sharing (Tethering)
	LanSharingEnabled bool   `json:"lanSharingEnabled,omitempty"`
	LanListenAddress  string `json:"lanListenAddress,omitempty"` // default "0.0.0.0"
	LanHTTPPort       int    `json:"lanHttpPort,omitempty"`
	LanSocksPort      int    `json:"lanSocksPort,omitempty"`
	LanAuthEnabled    bool   `json:"lanAuthEnabled,omitempty"`
	LanUsername       string `json:"lanUsername,omitempty"`
	LanPassword       string `json:"lanPassword,omitempty"`
}

// ServerInboundClient represents an authenticated user on the server
type ServerInboundClient struct {
	ID           string   `json:"id"`
	UUID         string   `json:"uuid,omitempty"`
	Password     string   `json:"password,omitempty"`
	Email        string   `json:"email,omitempty"`
	Flow         string   `json:"flow,omitempty"`
	AlterID      int      `json:"alterId,omitempty"`
	Security     string   `json:"security,omitempty"`
	Level        int      `json:"level,omitempty"`
	PreSharedKey string   `json:"preSharedKey,omitempty"`
	AllowedIPs   []string `json:"allowedIPs,omitempty"`
	KeepAlive    int      `json:"keepAlive,omitempty"`
}

// ServerInboundSpec defines a server listening port (for sentinel-panel)
type ServerInboundSpec struct {
	Tag           string                `json:"tag"`
	Protocol      string                `json:"protocol"` // "vless", "hysteria2", "trojan", etc.
	ListenAddress string                `json:"listenAddress"`
	Port          int                   `json:"port"`
	Transport     string                `json:"transport"`
	Security      string                `json:"security"`
	SNI           string                `json:"sni,omitempty"`
	CertPath      string                `json:"certPath,omitempty"`
	KeyPath       string                `json:"keyPath,omitempty"`
	PublicKey     string                `json:"publicKey,omitempty"`
	PrivateKey    string                `json:"privateKey,omitempty"`
	ShortIDs      []string              `json:"shortIds,omitempty"`
	Clients       []ServerInboundClient `json:"clients"`
	Multiplex     bool                  `json:"multiplex,omitempty"`

	// Hysteria 2 specific server options
	PortHop               string                 `json:"portHop,omitempty"`
	AdminPort             int                    `json:"adminPort,omitempty"`
	TrafficStatsSecret    string                 `json:"trafficStatsSecret,omitempty"`
	AuthURL               string                 `json:"authUrl,omitempty"`
	Insecure              bool                   `json:"insecure,omitempty"`
	ObfsType              string                 `json:"obfsType,omitempty"`
	ObfsPassword          string                 `json:"obfsPassword,omitempty"`
	BandwidthUp           string                 `json:"bandwidthUp,omitempty"`
	BandwidthDown         string                 `json:"bandwidthDown,omitempty"`
	IgnoreClientBandwidth bool                   `json:"ignoreClientBandwidth,omitempty"`
	CertMode              string                 `json:"certMode,omitempty"` // "self", "custom", "acme"
	SNIGuard              string                 `json:"sniGuard,omitempty"` // "dns-san", "strict", "disable"
	ClientCA              string                 `json:"clientCA,omitempty"`
	ECHKeyPath            string                 `json:"echKeyPath,omitempty"`
	ECHConfigList         string                 `json:"echConfigList,omitempty"`
	ACME                  *HysteriaACMESpec      `json:"acme,omitempty"`
	QUIC                  *HysteriaQUICSpec      `json:"quic,omitempty"`
	DisableUDP            bool                   `json:"disableUDP,omitempty"`
	UDPIdleTimeout        string                 `json:"udpIdleTimeout,omitempty"`
	SpeedTest             bool                   `json:"speedTest,omitempty"`
	MasqType              string                 `json:"masqType,omitempty"`
	MasqValue             string                 `json:"masqValue,omitempty"`
	MasqStatusCode        int                    `json:"masqStatusCode,omitempty"`
	MasqHeaders           map[string]string      `json:"masqHeaders,omitempty"`
	MasqRewriteHost       bool                   `json:"masqRewriteHost,omitempty"`
	MasqInsecure          bool                   `json:"masqInsecure,omitempty"`
	MasqListenHTTP        string                 `json:"masqListenHTTP,omitempty"`
	MasqListenHTTPS       string                 `json:"masqListenHTTPS,omitempty"`
	MasqForceHTTPS        bool                   `json:"masqForceHTTPS,omitempty"`
	HysteriaSniff         *HysteriaSniffSpec     `json:"hysteriaSniff,omitempty"`
	HysteriaACL           *HysteriaACLSpec       `json:"hysteriaAcl,omitempty"`
	HysteriaOutbounds     []map[string]interface{} `json:"hysteriaOutbounds,omitempty"`
	PrometheusListen      string                 `json:"prometheusListen,omitempty"`
	PrometheusPath        string                 `json:"prometheusPath,omitempty"`
	SocksPort             int                    `json:"socksPort,omitempty"`
	SocksUsername         string                 `json:"socksUsername,omitempty"`
	SocksPassword         string                 `json:"socksPassword,omitempty"`
	Fallbacks             []map[string]interface{} `json:"fallbacks,omitempty"`
	FinalMask             map[string]interface{} `json:"finalmask,omitempty"`
	RawSettings           map[string]interface{} `json:"settings,omitempty"`
	StreamSettings        map[string]interface{} `json:"streamSettings,omitempty"`
	Sniffing              map[string]interface{} `json:"sniffing,omitempty"`
}

// HysteriaACMESpec defines built-in ACME certificate issuance for Hysteria 2 server.
type HysteriaACMESpec struct {
	Domains    []string `json:"domains,omitempty"`
	Email      string   `json:"email,omitempty"`
	CA         string   `json:"ca,omitempty"`         // "letsencrypt" or "zerossl"
	Type       string   `json:"type,omitempty"`       // "http", "tls", "dns"
	ListenHost string   `json:"listenHost,omitempty"`
	Dir        string   `json:"dir,omitempty"`
	AltPort    int      `json:"altPort,omitempty"`
	EABKid     string   `json:"eabKid,omitempty"`
	EABHmacKey string   `json:"eabHmacKey,omitempty"`
}

// HysteriaQUICSpec configures Hysteria 2 QUIC transport parameters.
type HysteriaQUICSpec struct {
	InitStreamReceiveWindow uint64 `json:"initStreamReceiveWindow,omitempty"`
	MaxStreamReceiveWindow  uint64 `json:"maxStreamReceiveWindow,omitempty"`
	InitConnReceiveWindow   uint64 `json:"initConnReceiveWindow,omitempty"`
	MaxConnReceiveWindow    uint64 `json:"maxConnReceiveWindow,omitempty"`
	MaxIdleTimeout          string `json:"maxIdleTimeout,omitempty"`
	MaxIncomingStreams      int64  `json:"maxIncomingStreams,omitempty"`
	DisablePathMTUDiscovery bool   `json:"disablePathMTUDiscovery,omitempty"`
}

// HysteriaSniffSpec configures Hysteria 2 native sniffing.
type HysteriaSniffSpec struct {
	Enable        bool   `json:"enable,omitempty"`
	Timeout       string `json:"timeout,omitempty"`
	RewriteDomain bool   `json:"rewriteDomain,omitempty"`
}

// HysteriaACLSpec configures Hysteria 2 native ACL routing/blocking rules.
type HysteriaACLSpec struct {
	Inline        []string `json:"inline,omitempty"`
	File          string   `json:"file,omitempty"`
	GeoIP         string   `json:"geoip,omitempty"`
	GeoSite       string   `json:"geosite,omitempty"`
	GeoUpdateInterval string `json:"geoUpdateInterval,omitempty"`
}
