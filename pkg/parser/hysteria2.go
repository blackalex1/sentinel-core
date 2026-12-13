package parser

import (
	"fmt"
	"net/url"
	"strconv"
	"strings"

	"github.com/blackalex1/sentinel-core/pkg/ast"
)

func extractHysteriaAuthorityPorts(clean string) (normalized string, hostHop string) {
	idxScheme := strings.Index(clean, "://")
	if idxScheme == -1 {
		return clean, ""
	}
	prefix := clean[:idxScheme+3]
	rest := clean[idxScheme+3:]
	idxCut := strings.IndexAny(rest, "/?#")
	authority := rest
	suffix := ""
	if idxCut != -1 {
		authority = rest[:idxCut]
		suffix = rest[idxCut:]
	}
	userinfo := ""
	hostPort := authority
	if atIdx := strings.LastIndex(authority, "@"); atIdx != -1 {
		userinfo = authority[:atIdx+1]
		hostPort = authority[atIdx+1:]
	}
	host := hostPort
	portSpec := ""
	if strings.HasPrefix(hostPort, "[") {
		if closeIdx := strings.Index(hostPort, "]:"); closeIdx != -1 {
			host = hostPort[:closeIdx+1]
			portSpec = hostPort[closeIdx+2:]
		}
	} else if strings.Count(hostPort, ":") == 1 {
		colonIdx := strings.Index(hostPort, ":")
		host = hostPort[:colonIdx]
		portSpec = hostPort[colonIdx+1:]
	}
	if portSpec == "" || (!strings.Contains(portSpec, ",") && !strings.Contains(portSpec, "-")) {
		return clean, ""
	}
	firstTok := portSpec
	restAfterComma := ""
	if commaIdx := strings.Index(portSpec, ","); commaIdx != -1 {
		firstTok = portSpec[:commaIdx]
		restAfterComma = strings.TrimSpace(portSpec[commaIdx+1:])
	}
	firstPortStr := firstTok
	if dashIdx := strings.Index(firstTok, "-"); dashIdx != -1 {
		firstPortStr = firstTok[:dashIdx]
	}
	firstPortStr = strings.TrimSpace(firstPortStr)
	if p, err := strconv.Atoi(firstPortStr); err != nil || p <= 0 || p > 65535 {
		return clean, ""
	}
	if restAfterComma != "" && !strings.Contains(firstTok, "-") {
		hostHop = restAfterComma
	} else {
		hostHop = portSpec
	}
	return prefix + userinfo + host + ":" + firstPortStr + suffix, hostHop
}

func parseHysteria2(raw string) (*ast.ServerProfile, error) {
	cleanURI, fragment := extractFragmentAndClean(raw)
	clean := cleanURI
	if len(clean) >= 12 && strings.EqualFold(clean[:12], "hysteria2://") {
		clean = "hy2://" + clean[12:]
	} else if len(clean) >= 6 && strings.EqualFold(clean[:6], "hy2://") {
		clean = "hy2://" + clean[6:]
	}
	normalizedClean, hostHopSpec := extractHysteriaAuthorityPorts(clean)
	u, err := url.Parse(normalizedClean)
	if err != nil {
		return nil, fmt.Errorf("failed to parse hysteria2 URI: %w", err)
	}

	port := 443
	rawPort := u.Port()
	if rawPort != "" {
		p, err := strconv.Atoi(rawPort)
		if err != nil || p <= 0 || p > 65535 {
			return nil, fmt.Errorf("invalid port in hysteria2 URI: %s", rawPort)
		}
		port = p
	}

	if !isValidHost(u.Hostname()) {
		return nil, fmt.Errorf("invalid host in hysteria2 URI")
	}

	var username, password string
	if u.User != nil {
		username = u.User.Username()
		if p, ok := u.User.Password(); ok {
			password = p
		} else {
			password = username
			username = ""
		}
	}

	q := u.Query()
	portHopping := q.Get("mport")
	if portHopping == "" {
		portHopping = q.Get("ports")
	}
	if portHopping == "" {
		portHopping = q.Get("port_hopping")
	}
	if portHopping == "" {
		portHopping = q.Get("hop")
	}
	if portHopping == "" {
		portHopping = hostHopSpec
	}

	hopInterval := q.Get("hop-interval")
	if hopInterval == "" {
		hopInterval = q.Get("hopInterval")
	}
	if hopInterval == "" {
		hopInterval = q.Get("hop_interval")
	}

	fastOpen := isTruthyQueryParam(q.Get("fastopen")) || isTruthyQueryParam(q.Get("fastOpen"))
	lazy := isTruthyQueryParam(q.Get("lazy"))
	echConfigList := q.Get("ech")

	var alpn []string
	if alpnStr := q.Get("alpn"); alpnStr != "" {
		alpn = strings.Split(alpnStr, ",")
	}

	pinSHA256 := q.Get("pinSHA256")
	if pinSHA256 == "" {
		pinSHA256 = q.Get("pin_sha256")
	}
	if pinSHA256 == "" {
		pinSHA256 = q.Get("pin-sha256")
	}
	if pinSHA256 == "" {
		pinSHA256 = q.Get("pinnedPeerCertSha256")
	}
	if pinSHA256 == "" {
		pinSHA256 = q.Get("pinned_peer_cert_sha256")
	}
	if pinSHA256 == "" {
		pinSHA256 = q.Get("ca-sha256")
	}
	if pinSHA256 == "" {
		pinSHA256 = q.Get("pcs")
	}

	obfsType := q.Get("obfs")
	if obfsType == "" {
		obfsType = q.Get("obfs-type")
	}
	if obfsType == "" {
		obfsType = q.Get("obfs_type")
	}

	obfsPassword := q.Get("obfs-password")
	if obfsPassword == "" {
		obfsPassword = q.Get("obfs_password")
	}
	if obfsPassword == "" {
		obfsPassword = q.Get("obfsPassword")
	}
	if obfsPassword == "" {
		obfsPassword = q.Get("obfs-pass")
	}
	if obfsPassword == "" {
		obfsPassword = q.Get("obfspass")
	}
	if obfsPassword == "" {
		obfsPassword = q.Get("obfs_pass")
	}

	isInsecure := isTruthyQueryParam(q.Get("insecure")) || isTruthyQueryParam(q.Get("allowInsecure"))

	name := fragment
	if name == "" {
		name = u.Fragment
	}

	bwUp := q.Get("up")
	if bwUp == "" {
		bwUp = q.Get("upmbps")
	}
	if bwUp == "" {
		bwUp = q.Get("up_mbps")
	}
	if bwUp == "" {
		bwUp = q.Get("upload")
	}

	bwDown := q.Get("down")
	if bwDown == "" {
		bwDown = q.Get("downmbps")
	}
	if bwDown == "" {
		bwDown = q.Get("down_mbps")
	}
	if bwDown == "" {
		bwDown = q.Get("download")
	}

	profile := &ast.ServerProfile{
		Protocol:             ast.ProtoHysteria2,
		Username:             username,
		Password:             password,
		Address:              u.Hostname(),
		Port:                 port,
		Name:                 name,
		SNI:                  q.Get("sni"),
		Insecure:             isInsecure,
		PinnedPeerCertSha256: pinSHA256,
		ECHConfigList:        echConfigList,
		ObfsType:             obfsType,
		ObfsPassword:         obfsPassword,
		PortHopping:          portHopping,
		HopInterval:          hopInterval,
		FastOpen:             fastOpen,
		Lazy:                 lazy,
		BandwidthUp:          bwUp,
		BandwidthDown:        bwDown,
		ALPN:                 alpn,
	}

	if profile.Name == "" {
		profile.Name = fmt.Sprintf("Hy2-%s:%d", profile.Address, profile.Port)
	}
	profile.Normalize()
	return profile, nil
}

func generateHysteria2(p *ast.ServerProfile) (string, error) {
	q := url.Values{}
	if p.SNI != "" {
		q.Set("sni", p.SNI)
	}
	if p.Insecure {
		q.Set("insecure", "1")
	}
	if p.ObfsType != "" {
		q.Set("obfs", p.ObfsType)
	}
	if p.ObfsPassword != "" {
		q.Set("obfs-password", p.ObfsPassword)
	}
	if p.PortHopping != "" {
		q.Set("mport", p.PortHopping)
	}
	if p.HopInterval != "" {
		q.Set("hop-interval", p.HopInterval)
	}
	if p.FastOpen {
		q.Set("fastopen", "1")
	}
	if p.Lazy {
		q.Set("lazy", "1")
	}
	if p.BandwidthUp != "" {
		q.Set("up", p.BandwidthUp)
	}
	if p.BandwidthDown != "" {
		q.Set("down", p.BandwidthDown)
	}
	if p.PinnedPeerCertSha256 != "" {
		q.Set("pinSHA256", p.PinnedPeerCertSha256)
	}
	if p.Mldsa65Verify != "" {
		q.Set("pqv", p.Mldsa65Verify)
	}
	if p.ECHConfigList != "" {
		q.Set("ech", p.ECHConfigList)
	}
	if len(p.ALPN) > 0 {
		q.Set("alpn", strings.Join(p.ALPN, ","))
	}

	queryStr := q.Encode()
	var authStr string
	if p.Username != "" && p.Password != "" {
		authStr = url.UserPassword(p.Username, p.Password).String()
	} else if p.Password != "" {
		authStr = url.User(p.Password).String()
	} else if p.Username != "" {
		authStr = url.User(p.Username).String()
	} else {
		authStr = "secret"
	}

	uri := fmt.Sprintf("hysteria2://%s@%s", authStr, formatHostPort(p.Address, p.Port))
	if queryStr != "" {
		uri += "?" + queryStr
	}
	if p.Name != "" {
		uri += "#" + url.PathEscape(p.Name)
	}
	return uri, nil
}
