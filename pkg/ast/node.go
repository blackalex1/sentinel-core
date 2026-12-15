package ast

import (
	"encoding/json"
	"fmt"
	"strings"
)

// Protocol constants
const (
	ProtoVLESS       = "vless"
	ProtoVMess       = "vmess"
	ProtoTrojan      = "trojan"
	ProtoShadowsocks = "shadowsocks"
	ProtoShadowTLS   = "shadowtls"
	ProtoHysteria2   = "hysteria2"
	ProtoTUIC        = "tuic"
	ProtoWireGuard   = "wireguard"
	ProtoSocks       = "socks"
	ProtoHTTP        = "http"
	ProtoDirect      = "direct"
	ProtoBlock       = "block"
	ProtoDokodemo    = "dokodemo-door"
	ProtoTun         = "tun"
	ProtoLoopback    = "loopback"
	ProtoMasque      = "masque"
	ProtoDNS         = "dns"
	ProtoAnyTLS      = "anytls"
	ProtoMixed       = "mixed"
	ProtoNaive       = "naive"
	ProtoRedirect    = "redirect"
	ProtoTProxy      = "tproxy"
	ProtoHysteria1   = "hysteria1"
)

// Transport constants
const (
	TransportTCP         = "tcp"
	TransportRaw         = "raw"
	TransportGRPC        = "grpc"
	TransportWS          = "ws"
	TransportHTTP        = "http"
	TransportH2          = "h2"
	TransportQUIC        = "quic"
	TransportKCP         = "kcp"
	TransportXHTTP       = "xhttp"
	TransportSplitHTTP   = "splithttp"
	TransportHTTPUpgrade = "httpupgrade"
	TransportHysteria    = "hysteria"
	TransportMasque      = "masque"
)

// Security constants
const (
	SecurityNone      = "none"
	SecurityTLS       = "tls"
	SecurityReality   = "reality"
	SecurityShadowTLS = "shadowtls"
)

// ServerProfile represents a fully typed, protocol-agnostic proxy endpoint specification.
type ServerProfile struct {
	ID        string `json:"id,omitempty"`
	Name      string `json:"name,omitempty"`
	Protocol  string `json:"protocol"`
	Address   string `json:"address"`
	Port      int    `json:"port"`
	Transport string `json:"transport,omitempty"`
	Security  string `json:"security,omitempty"`

	// Common credentials
	UUID     string `json:"uuid,omitempty"`
	Password string `json:"password,omitempty"`
	Username string `json:"username,omitempty"`

	// TLS & Reality settings
	SNI               string   `json:"sni,omitempty"`
	ALPN              []string `json:"alpn,omitempty"`
	Fingerprint       string   `json:"fingerprint,omitempty"`
	Insecure          bool     `json:"insecure,omitempty"`
	Curves            []string `json:"curves,omitempty"`
	DisableSystemRoot bool     `json:"disableSystemRoot,omitempty"`
	ECHConfigList     string   `json:"echConfigList,omitempty"`
	ECHServerKeys     string   `json:"echServerKeys,omitempty"`
	MinVersion        string   `json:"minVersion,omitempty"`
	MaxVersion        string   `json:"maxVersion,omitempty"`
	CipherSuites             string `json:"cipherSuites,omitempty"`
	DisableSNI               bool   `json:"disableSni,omitempty"`
	TLSFragment              bool   `json:"tlsFragment,omitempty"`
	TLSFragmentFallbackDelay string `json:"tlsFragmentFallbackDelay,omitempty"`
	TLSRecordFragment        bool   `json:"tlsRecordFragment,omitempty"`
	TLSSpoof                 string `json:"tlsSpoof,omitempty"`
	TLSSpoofMethod           string `json:"tlsSpoofMethod,omitempty"`
	ClientCertificatePath    string `json:"clientCertificatePath,omitempty"`
	ClientKeyPath            string `json:"clientKeyPath,omitempty"`

	// Reality specific
	PublicKey     string `json:"publicKey,omitempty"`
	ShortID       string `json:"shortId,omitempty"`
	SpiderX       string `json:"spiderX,omitempty"`
	Mldsa65Verify string `json:"mldsa65Verify,omitempty"`

	// Post-Quantum Cryptography flag (Kyber768 / ML-KEM)
	PostQuantum bool `json:"postQuantum,omitempty"`

	// Flow & Mux & VLESS/VMess parameters
	Flow                string `json:"flow,omitempty"`       // e.g. "xtls-rprx-vision", "xtls-rprx-vision-udp443"
	Encryption          string `json:"encryption,omitempty"` // e.g. "mlkem768x25519plus.native.0rtt..."
	AlterID             int    `json:"alterId,omitempty"`
	GlobalPadding       bool   `json:"globalPadding,omitempty"`
	AuthenticatedLength bool   `json:"authenticatedLength,omitempty"`
	Seed                string `json:"seed,omitempty"`
	Mux                 bool   `json:"mux,omitempty"`
	MuxConcurrency      int    `json:"muxConcurrency,omitempty"`
	XUDPConcurrency     int    `json:"xudpConcurrency,omitempty"`
	XUDPProxyUDP443     string `json:"xudpProxyUDP443,omitempty"`
	MultiplexProtocol   string `json:"multiplexProtocol,omitempty"` // "h2mux", "smux", "yamux"
	MuxMaxConnections   int    `json:"muxMaxConnections,omitempty"`
	MuxMinStreams       int    `json:"muxMinStreams,omitempty"`
	MuxMaxStreams       int    `json:"muxMaxStreams,omitempty"`
	MuxPadding          bool   `json:"muxPadding,omitempty"`
	MuxBrutal           bool   `json:"muxBrutal,omitempty"`
	MuxBrutalUp         int    `json:"muxBrutalUp,omitempty"`
	MuxBrutalDown       int    `json:"muxBrutalDown,omitempty"`

	// Sockopt & Routing / Sing-box Dialer parameters
	SockoptMark    int         `json:"mark,omitempty"`
	TCPFastOpen    interface{} `json:"tcpFastOpen,omitempty"`
	DialerProxy    string      `json:"dialerProxy,omitempty"`
	Detour         string      `json:"detour,omitempty"`
	SendThrough    string      `json:"sendThrough,omitempty"`
	InterfaceName  string      `json:"interface,omitempty"`
	DomainStrategy string      `json:"domainStrategy,omitempty"`
	DomainResolver string      `json:"domainResolver,omitempty"`
	ConnectTimeout string      `json:"connectTimeout,omitempty"`
	UDPFragment    *bool       `json:"udpFragment,omitempty"`
	UDPOverTCP     bool        `json:"udpOverTcp,omitempty"`
	PacketEncoding string      `json:"packetEncoding,omitempty"`
	TCPMptcp       bool        `json:"tcpMptcp,omitempty"`
	InboundTag     string      `json:"inboundTag,omitempty"` // for loopback outbound
	Redirect       string      `json:"redirect,omitempty"`   // for freedom outbound
	UserLevel      int         `json:"userLevel,omitempty"`

	// Transport layer parameters
	Path                    string                 `json:"path,omitempty"`
	Host                    string                 `json:"host,omitempty"`
	ServiceName             string                 `json:"serviceName,omitempty"`
	Authority               string                 `json:"authority,omitempty"`
	HeaderType              string                 `json:"headerType,omitempty"`
	XHTTPMode               string                 `json:"xhttpMode,omitempty"`
	MultiMode               bool                   `json:"multiMode,omitempty"`
	Headers                 map[string]string      `json:"headers,omitempty"`
	AcceptProxyProtocol     bool                   `json:"acceptProxyProtocol,omitempty"`
	GRPCIdleTimeout         int                    `json:"grpcIdleTimeout,omitempty"`
	GRPCHealthCheckTimeout  int                    `json:"grpcHealthCheckTimeout,omitempty"`
	GRPCPermitWithoutStream bool                   `json:"grpcPermitWithoutStream,omitempty"`
	GRPCInitialWindowsSize  int                    `json:"grpcInitialWindowsSize,omitempty"`
	MKCPMTU                 int                    `json:"mkcpMtu,omitempty"`
	MKCPTTI                 int                    `json:"mkcpTti,omitempty"`
	MKCPUplinkCapacity      int                    `json:"mkcpUplinkCapacity,omitempty"`
	MKCPDownlinkCapacity    int                    `json:"mkcpDownlinkCapacity,omitempty"`
	MKCPReadBufferSize      int                    `json:"mkcpReadBufferSize,omitempty"`
	MKCPWriteBufferSize     int                    `json:"mkcpWriteBufferSize,omitempty"`
	MKCPCongestion          bool                   `json:"mkcpCongestion,omitempty"`
	FinalMask               map[string]interface{} `json:"finalmask,omitempty"`
	QuicBrutalUp            string                 `json:"brutalUp,omitempty"`
	QuicBrutalDown          string                 `json:"brutalDown,omitempty"`

	// Shadowsocks / ShadowTLS parameters
	Cipher           string `json:"cipher,omitempty"`
	ShadowTLSVersion int    `json:"shadowTlsVersion,omitempty"`
	ShadowTLSPassword string `json:"shadowTlsPassword,omitempty"`
	ShadowTLSSNI     string `json:"shadowTlsSni,omitempty"`

	// Hysteria 2 specific parameters
	BandwidthUp             string `json:"bandwidthUp,omitempty"`
	BandwidthDown           string `json:"bandwidthDown,omitempty"`
	ObfsType                string `json:"obfsType,omitempty"` // e.g. "salamander" or "gecko"
	ObfsPassword            string `json:"obfsPassword,omitempty"`
	PortHopping             string `json:"portHopping,omitempty"` // e.g. "20000-40000" or "443,1000-2000"
	HopInterval                 string `json:"hopInterval,omitempty"` // e.g. "30s"
	HopIntervalMax              string `json:"hopIntervalMax,omitempty"`
	BBRProfile                  string `json:"bbrProfile,omitempty"` // "standard", "conservative", "aggressive"
	BrutalDebug                 bool   `json:"brutalDebug,omitempty"`
	DisableChromeParrot         bool   `json:"disableChromeParrot,omitempty"`
	Realm                       string `json:"realm,omitempty"`
	FastOpen                    bool   `json:"fastOpen,omitempty"`
	Lazy                        bool   `json:"lazy,omitempty"`
	DisablePathMTUDiscovery     bool   `json:"disablePathMTUDiscovery,omitempty"`
	QUICKeepAlivePeriod         string `json:"quicKeepAlivePeriod,omitempty"`
	QUICMaxIdleTimeout          string `json:"quicMaxIdleTimeout,omitempty"`
	QUICInitStreamReceiveWindow uint64 `json:"quicInitStreamReceiveWindow,omitempty"`
	QUICMaxStreamReceiveWindow  uint64 `json:"quicMaxStreamReceiveWindow,omitempty"`
	QUICInitConnReceiveWindow   uint64 `json:"quicInitConnReceiveWindow,omitempty"`
	QUICMaxConnReceiveWindow    uint64 `json:"quicMaxConnReceiveWindow,omitempty"`
	PinnedPeerCertSha256        string `json:"pinnedPeerCertSha256,omitempty"` // e.g. SHA256 pin for Hysteria 2 / Sing-box TLS

	// TUIC / AnyTLS / Naive specific parameters
	CongestionControl        string `json:"congestionControl,omitempty"` // bbr, cubic, new_reno
	UDPRelayMode             string `json:"udpRelayMode,omitempty"`      // native, quic
	UDPOverStream            bool   `json:"udpOverStream,omitempty"`
	ZeroRTTHandshake         bool   `json:"zeroRttHandshake,omitempty"`
	AuthTimeout              string `json:"authTimeout,omitempty"`
	Heartbeat                string `json:"heartbeat,omitempty"`
	IdleSessionCheckInterval string `json:"idleSessionCheckInterval,omitempty"`
	IdleSessionTimeout       string `json:"idleSessionTimeout,omitempty"`
	MinIdleSession           int    `json:"minIdleSession,omitempty"`
	QUIC                     bool   `json:"quic,omitempty"`
	QUICCongestionControl    string `json:"quicCongestionControl,omitempty"`
	InsecureConcurrency      int    `json:"insecureConcurrency,omitempty"`

	// WireGuard & MASQUE specific parameters
	PrivateKey      string   `json:"privateKey,omitempty"`
	SecretKey       string   `json:"secretKey,omitempty"`
	PeerPublicKey   string   `json:"peerPublicKey,omitempty"`
	PreSharedKey    string   `json:"preSharedKey,omitempty"`
	Endpoint        string   `json:"endpoint,omitempty"`
	LocalAddress    []string `json:"localAddress,omitempty"` // e.g. ["10.0.0.2/32"]
	MTU             int      `json:"mtu,omitempty"`
	ReservedBytes   []int    `json:"reservedBytes,omitempty"` // e.g. [0, 0, 0]
	Workers         int      `json:"workers,omitempty"`
	SystemInterface bool     `json:"systemInterface,omitempty"`

	// Fallback / URLTest Group parameters
	BackupOutbounds     []string         `json:"backupOutbounds,omitempty"`
	BackupProfiles      []*ServerProfile `json:"backupProfiles,omitempty"`
	FallbackStrategy    string           `json:"fallbackStrategy,omitempty"` // priority, least_ping, load_balance
	HealthCheckURL      string           `json:"healthCheckUrl,omitempty"`
	HealthCheckInterval int              `json:"healthCheckInterval,omitempty"`

	// Dynamic extra parameters
	Extra map[string]interface{} `json:"extra,omitempty"`

	// Original full raw JSON configuration (from subscription provider)
	RawJSONConfig string `json:"rawJsonConfig,omitempty"`
}

// Normalize sanitizes and standardizes all string fields in the profile.
func (p *ServerProfile) Normalize() {
	p.Protocol = strings.ToLower(strings.TrimSpace(p.Protocol))
	p.Address = strings.TrimSpace(p.Address)
	if strings.HasPrefix(p.Address, "[") && strings.HasSuffix(p.Address, "]") {
		clean := strings.Trim(p.Address, "[]")
		if strings.Contains(clean, ":") {
			p.Address = clean
		}
	}
	if p.Transport == "" {
		if p.Protocol == ProtoMasque {
			p.Transport = TransportMasque
		} else {
			p.Transport = TransportTCP
		}
	} else {
		p.Transport = strings.ToLower(strings.TrimSpace(p.Transport))
	}

	if p.Security == "" {
		if p.PublicKey != "" {
			p.Security = SecurityReality
		} else if p.SNI != "" || p.Insecure {
			p.Security = SecurityTLS
		} else {
			p.Security = SecurityNone
		}
	} else {
		p.Security = strings.ToLower(strings.TrimSpace(p.Security))
	}

	if p.Fingerprint == "" && (p.Security == SecurityTLS || p.Security == SecurityReality) {
		p.Fingerprint = "chrome"
	}
}

// Validate checks if the minimal necessary fields are present.
func (p *ServerProfile) Validate() error {
	if p.Protocol == "" {
		return fmt.Errorf("protocol cannot be empty")
	}
	protoLower := strings.ToLower(strings.TrimSpace(p.Protocol))
	if protoLower == ProtoLoopback || protoLower == ProtoBlock || protoLower == "blackhole" || protoLower == ProtoDirect || protoLower == "freedom" || protoLower == ProtoDNS {
		return nil
	}
	if p.Address == "" {
		return fmt.Errorf("server address cannot be empty")
	}
	if p.Port <= 0 || p.Port > 65535 {
		return fmt.Errorf("invalid port: %d", p.Port)
	}
	return nil
}

// ToJSON serializes the profile to pretty JSON string.
func (p *ServerProfile) ToJSON() (string, error) {
	bytes, err := json.MarshalIndent(p, "", "  ")
	if err != nil {
		return "", err
	}
	return string(bytes), nil
}
