package mihomo

import (
	"fmt"
	"sort"
	"strconv"
	"strings"
)

type shareContext struct {
	req            ClientShareRequest
	client         map[string]any
	protocol       string
	host           string
	port           int
	displayName    string
	clientEmail    string
	settings       map[string]any
	streamSettings map[string]any
	network        string
	security       string
	flow           string
	alterID        int
	securityCipher string
}

// BuildClientShare produces share URI(s), Mihomo proxy map, and Clash/Mihomo YAML text.
func BuildClientShare(req ClientShareRequest) (*ClientShareResult, error) {
	inbound := req.Inbound
	if inbound == nil {
		inbound = map[string]any{}
	}
	client := req.Client
	if client == nil {
		client = map[string]any{}
	}
	req.Inbound = inbound
	req.Client = client

	protocol := strings.ToLower(strings.TrimSpace(toStr(inbound["protocol"])))
	port := toInt(inbound["port"], 0)
	remark := firstNonEmptyStr(inbound["remark"])
	if remark == "" {
		remark = "VPN"
	}
	host := strings.Trim(strings.TrimSpace(req.Host), "[] \t")

	clientEmail := toStr(client["email"])
	if _, hasEmail := client["email"]; !hasEmail {
		clientEmail = "client"
	}
	displayName := fmt.Sprintf("%s-%s", remark, clientEmail)

	settings := asMap(inbound["settings"])
	if settings == nil {
		settings = map[string]any{}
	}
	streamSettings := asMap(inbound["stream_settings"])
	if streamSettings == nil {
		streamSettings = asMap(inbound["streamSettings"])
	}
	if streamSettings == nil {
		streamSettings = map[string]any{}
	}

	security := firstNonEmptyStr(streamSettings["security"])
	if security == "" {
		security = "none"
	}
	network := firstNonEmptyStr(streamSettings["network"])
	if network == "" {
		network = "tcp"
	}

	flow := ""
	alterID := 0
	securityCipher := "auto"
	for _, scAny := range asSlice(settings["clients"]) {
		sc := asMap(scAny)
		if sc == nil {
			continue
		}
		if toStr(sc["email"]) == clientEmail {
			flow = toStr(sc["flow"])
			alterID = toInt(sc["alterId"], 0)
			if cSec := firstNonEmptyStr(sc["security"]); cSec != "" {
				securityCipher = cSec
			}
			break
		}
	}

	ctx := shareContext{
		req:            req,
		client:         client,
		protocol:       protocol,
		host:           host,
		port:           port,
		displayName:    displayName,
		clientEmail:    clientEmail,
		settings:       settings,
		streamSettings: streamSettings,
		network:        network,
		security:       security,
		flow:           flow,
		alterID:        alterID,
		securityCipher: securityCipher,
	}

	links := make([]string, 0, 1)
	if link := buildLinkForProtocol(ctx); link != "" {
		links = append(links, link)
	}
	mihomoProxy := buildMihomoForProtocol(ctx)
	mihomoYAML := ""
	if len(mihomoProxy) > 0 {
		mihomoYAML = MarshalProxiesYAML([]map[string]any{mihomoProxy})
	}

	return &ClientShareResult{
		Success:     true,
		Links:       links,
		MihomoProxy: mihomoProxy,
		MihomoYAML:  mihomoYAML,
	}, nil
}

func mapVal(m map[string]any, key string) any {
	if m == nil {
		return nil
	}
	return m[key]
}

func firstNonEmptyVal(vals ...any) any {
	for _, v := range vals {
		if toStr(v) != "" {
			return v
		}
	}
	return nil
}

func extractLeadingPositiveInt(raw any) string {
	s := strings.TrimSpace(toStr(raw))
	if s == "" {
		return ""
	}
	fields := strings.Fields(s)
	if len(fields) == 0 {
		return ""
	}
	if n, err := strconv.Atoi(fields[0]); err == nil && n > 0 {
		return s
	}
	return ""
}

func findSettingsClient(client, settings map[string]any, clientEmail string) map[string]any {
	uid := firstNonEmptyStr(client["client_uuid_or_pwd"])
	for _, scAny := range asSlice(settings["clients"]) {
		sc := asMap(scAny)
		if sc == nil {
			continue
		}
		if clientMatches(sc, clientEmail, uid, "id", "password") {
			return sc
		}
	}
	return map[string]any{}
}

func clientMatches(sc map[string]any, clientEmail, uid string, idKeys ...string) bool {
	if clientEmail != "" && toStr(sc["email"]) == clientEmail {
		return true
	}
	if uid == "" {
		return false
	}
	for _, key := range idKeys {
		if toStr(sc[key]) == uid {
			return true
		}
	}
	return false
}

func resolveMatchedClientSecret(client, settings map[string]any, clientEmail string, idKeys, secretKeys []string, fallbacks ...any) string {
	uid := firstNonEmptyStr(client["client_uuid_or_pwd"])
	for _, scAny := range asSlice(settings["clients"]) {
		sc := asMap(scAny)
		if sc == nil || !clientMatches(sc, clientEmail, uid, idKeys...) {
			continue
		}
		vals := make([]any, 0, len(secretKeys))
		for _, k := range secretKeys {
			vals = append(vals, sc[k])
		}
		if secret := firstNonEmptyStr(vals...); secret != "" {
			return secret
		}
	}
	return firstNonEmptyStr(fallbacks...)
}

func resolveTUICPassword(client, settings map[string]any, clientEmail string) string {
	return resolveMatchedClientSecret(
		client, settings, clientEmail,
		[]string{"id", "uuid"},
		[]string{"password", "auth"},
		settings["password"],
	)
}

func resolveShadowTLSPassword(client, settings map[string]any, clientEmail string) string {
	uid := firstNonEmptyStr(client["client_uuid_or_pwd"])
	return resolveMatchedClientSecret(
		client, settings, clientEmail,
		[]string{"id", "password"},
		[]string{"password", "id"},
		settings["password"], uid,
	)
}

func resolveShadowTLSSNI(settings, streamSettings map[string]any) string {
	hs := asMap(settings["handshake"])
	if sni := firstNonEmptyStr(settings["handshakeServer"], settings["handshake_server"], mapVal(hs, "server")); sni != "" {
		return sni
	}
	if hsMap := asMap(firstNonEmptyVal(settings["handshakeForServerName"], settings["handshake_for_server_name"])); len(hsMap) > 0 {
		keys := make([]string, 0, len(hsMap))
		for k := range hsMap {
			if trimmed := strings.TrimSpace(k); trimmed != "" {
				keys = append(keys, trimmed)
			}
		}
		sort.Strings(keys)
		if len(keys) > 0 {
			return keys[0]
		}
	}
	ts := asMap(streamSettings["tlsSettings"])
	return firstNonEmptyStr(mapVal(ts, "serverName"), settings["shadowTlsSni"], settings["sni"])
}

type wgExtracted struct {
	privateKey      string
	serverPublicKey string
	preSharedKey    string
	allowedIPs      []string
	mtu             int
	reserved        []int
}

func extractWireGuardFields(client, settings map[string]any) wgExtracted {
	cEmail := firstNonEmptyStr(client["email"])
	cSecret := firstNonEmptyStr(client["client_uuid_or_pwd"], client["privateKey"])
	cAllowed := parseStrList(firstNonEmptyVal(client["allowed_ips"], client["allowedIps"]))

	peers := asSlice(settings["peers"])
	var matched map[string]any
	for _, pAny := range peers {
		peer := asMap(pAny)
		if peer == nil {
			continue
		}
		pEmail := firstNonEmptyStr(peer["email"])
		pPub := firstNonEmptyStr(peer["publicKey"])
		if (cEmail != "" && pEmail == cEmail) || (cSecret != "" && pPub == cSecret) {
			matched = peer
			break
		}
	}
	if matched == nil && len(peers) > 0 && cEmail == "" {
		matched = asMap(peers[0])
	}

	psk := firstNonEmptyStr(mapVal(matched, "preSharedKey"), settings["preSharedKey"])
	if len(cAllowed) == 0 && matched != nil {
		cAllowed = parseStrList(firstNonEmptyVal(matched["allowedIPs"], matched["allowed_ips"]))
	}
	privKey := firstNonEmptyStr(client["privateKey"], cSecret)
	srvPub := firstNonEmptyStr(settings["publicKey"], mapVal(matched, "serverPublicKey"))
	mtu := toInt(settings["mtu"], 1420)
	if mtu <= 0 {
		mtu = 1420
	}

	var reserved []int
	if rawRes := settings["reserved"]; rawRes != nil {
		switch tv := rawRes.(type) {
		case []any:
			for _, item := range tv {
				if n, err := strconv.Atoi(strings.TrimSpace(toStr(item))); err == nil {
					reserved = append(reserved, n)
				}
			}
		case string:
			for _, part := range strings.Split(tv, ",") {
				if n, err := strconv.Atoi(strings.TrimSpace(part)); err == nil {
					reserved = append(reserved, n)
				}
			}
		}
	}

	return wgExtracted{
		privateKey:      privKey,
		serverPublicKey: srvPub,
		preSharedKey:    psk,
		allowedIPs:      cAllowed,
		mtu:             mtu,
		reserved:        reserved,
	}
}
