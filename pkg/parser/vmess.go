package parser

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"strconv"
	"strings"

	"github.com/blackalex1/sentinel-core/pkg/ast"
)

type flexInt int

func (f *flexInt) UnmarshalJSON(data []byte) error {
	s := strings.TrimSpace(string(data))
	if s == "" || s == "null" {
		return nil
	}
	if len(s) >= 2 && s[0] == '"' && s[len(s)-1] == '"' {
		unquoted, err := strconv.Unquote(s)
		if err != nil {
			return nil
		}
		p, _ := strconv.Atoi(strings.TrimSpace(unquoted))
		*f = flexInt(p)
		return nil
	}
	var n float64
	if err := json.Unmarshal(data, &n); err == nil {
		*f = flexInt(int(n))
	}
	return nil
}

func parseVMess(raw string) (*ast.ServerProfile, error) {
	cleanURI, fragment := extractFragmentAndClean(raw)
	b64 := cleanURI
	if len(b64) >= 8 && strings.EqualFold(b64[:8], "vmess://") {
		b64 = b64[8:]
	}
	decoded, err := decodeBase64Safe(b64)
	if err != nil {
		return nil, fmt.Errorf("failed to decode vmess base64: %w", err)
	}

	var v struct {
		PS       string  `json:"ps"`
		Add      string  `json:"add"`
		Port     flexInt `json:"port"`
		ID       string  `json:"id"`
		Net      string  `json:"net"`
		Type     string  `json:"type"`
		Host     string  `json:"host"`
		Path     string  `json:"path"`
		TLS      string  `json:"tls"`
		SNI      string  `json:"sni"`
		ALPN     string  `json:"alpn"`
		FP       string  `json:"fp"`
		Aid      flexInt `json:"aid"`
		Scy      string  `json:"scy"`
		Cipher   string  `json:"cipher"`
		Insecure flexInt `json:"insecure"`
	}

	if err := json.Unmarshal([]byte(decoded), &v); err != nil {
		return nil, fmt.Errorf("failed to parse vmess json: %w", err)
	}

	port := int(v.Port)
	if !isValidHost(v.Add) || port <= 0 || port > 65535 || strings.TrimSpace(v.ID) == "" {
		return nil, fmt.Errorf("invalid vmess host, port, or id")
	}

	var alpn []string
	if v.ALPN != "" {
		alpn = strings.Split(v.ALPN, ",")
	}

	name := v.PS
	if name == "" {
		name = fragment
	}

	cipher := v.Scy
	if cipher == "" {
		cipher = v.Cipher
	}

	profile := &ast.ServerProfile{
		Protocol:    ast.ProtoVMess,
		Name:        name,
		Address:     strings.Trim(v.Add, "[]"),
		Port:        port,
		UUID:        v.ID,
		Cipher:      cipher,
		AlterID:     int(v.Aid),
		Transport:   v.Net,
		Path:        v.Path,
		Host:        v.Host,
		HeaderType:  v.Type,
		SNI:         v.SNI,
		Fingerprint: v.FP,
		ALPN:        alpn,
		Insecure:    int(v.Insecure) == 1,
	}
	if strings.EqualFold(v.Net, ast.TransportGRPC) && profile.ServiceName == "" && v.Path != "" {
		profile.ServiceName = v.Path
	}
	if strings.EqualFold(v.TLS, "tls") {
		profile.Security = ast.SecurityTLS
	}

	if profile.Name == "" {
		profile.Name = fmt.Sprintf("VMess-%s:%d", profile.Address, profile.Port)
	}
	profile.Normalize()
	return profile, nil
}

func generateVMess(p *ast.ServerProfile) (string, error) {
	netType := p.Transport
	if netType == "" {
		netType = "tcp"
	}
	headerType := p.HeaderType
	if headerType == "" {
		headerType = "none"
	}
	tlsVal := p.Security
	if tlsVal == "" {
		tlsVal = "none"
	}
	pathVal := p.Path
	if pathVal == "" && strings.EqualFold(netType, ast.TransportGRPC) && p.ServiceName != "" {
		pathVal = p.ServiceName
	}

	aidStr := "0"
	if p.AlterID > 0 {
		aidStr = strconv.Itoa(p.AlterID)
	}
	vmessMap := map[string]interface{}{
		"v":    "2",
		"ps":   p.Name,
		"add":  strings.Trim(p.Address, "[]"),
		"port": strconv.Itoa(p.Port),
		"id":   p.UUID,
		"aid":  aidStr,
		"net":  netType,
		"type": headerType,
		"host": p.Host,
		"path": pathVal,
		"tls":  tlsVal,
		"sni":  p.SNI,
		"fp":   p.Fingerprint,
	}
	if p.Cipher != "" {
		vmessMap["scy"] = p.Cipher
	}
	if len(p.ALPN) > 0 {
		vmessMap["alpn"] = strings.Join(p.ALPN, ",")
	}
	if p.Insecure {
		vmessMap["insecure"] = "1"
	}

	jsonBytes, err := json.Marshal(vmessMap)
	if err != nil {
		return "", err
	}
	return "vmess://" + base64.StdEncoding.EncodeToString(jsonBytes), nil
}
