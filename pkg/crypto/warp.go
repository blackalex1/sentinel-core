package crypto

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"
)

var warpRegistrationURL = "https://api.cloudflareclient.com/v0a2158/reg"

// WARPAccount represents a newly registered Cloudflare WARP WireGuard client profile.
type WARPAccount struct {
	PrivateKey    string `json:"private_key"`
	PublicKey     string `json:"public_key"`
	AddressV4     string `json:"address_v4"`
	AddressV6     string `json:"address_v6"`
	PeerPublicKey string `json:"peer_public_key"`
	Endpoint      string `json:"endpoint"`
	Reserved      []int  `json:"reserved"`
}

type warpRegisterResponse struct {
	ClientIdentity string `json:"client_identity"`
	Config         struct {
		ClientIdentity string `json:"client_identity"`
		ClientID       string `json:"client_id"`
		Interface      struct {
			ClientIdentity string `json:"client_identity"`
			Addresses      struct {
				V4 string `json:"v4"`
				V6 string `json:"v6"`
			} `json:"addresses"`
		} `json:"interface"`
		Peers []struct {
			PublicKey string `json:"public_key"`
			Endpoint  struct {
				Host string `json:"host"`
			} `json:"endpoint"`
		} `json:"peers"`
	} `json:"config"`
}

func decodeWARPReservedBytes(candidates ...string) []int {
	for _, raw := range candidates {
		trimmed := strings.TrimSpace(raw)
		if trimmed == "" {
			continue
		}
		if decoded, err := base64.StdEncoding.DecodeString(trimmed); err == nil && len(decoded) >= 3 {
			return []int{int(decoded[0]), int(decoded[1]), int(decoded[2])}
		}
	}
	return []int{0, 0, 0}
}

// RegisterWARPAccount generates a Curve25519 keypair and registers a free WARP profile via Cloudflare API.
func RegisterWARPAccount() (*WARPAccount, error) {
	return RegisterWARPAccountWithClient(&http.Client{Timeout: 15 * time.Second})
}

// RegisterWARPAccountWithClient performs Cloudflare WARP registration using the caller-provided HTTP client.
func RegisterWARPAccountWithClient(client *http.Client) (*WARPAccount, error) {
	if client == nil {
		client = &http.Client{Timeout: 15 * time.Second}
	}
	kp, err := GenerateWireGuardKeyPair()
	if err != nil {
		return nil, err
	}

	payload := map[string]interface{}{
		"key":          kp.PublicKey,
		"install_id":   "",
		"fcm_token":    "",
		"referrer":     "",
		"warp_enabled": true,
		"tos":          "2020-06-30T00:00:00.000+02:00",
		"type":         "Android",
		"locale":       "en_US",
	}
	bodyBytes, err := json.Marshal(payload)
	if err != nil {
		return nil, fmt.Errorf("failed to marshal WARP request: %w", err)
	}

	req, err := http.NewRequest(http.MethodPost, warpRegistrationURL, bytes.NewReader(bodyBytes))
	if err != nil {
		return nil, fmt.Errorf("failed to create WARP HTTP request: %w", err)
	}
	req.Header.Set("Content-Type", "application/json; charset=UTF-8")
	req.Header.Set("User-Agent", "okhttp/3.12.1")

	resp, err := client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("WARP API request failed: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()

	respBody, err := io.ReadAll(io.LimitReader(resp.Body, 1024*1024))
	if err != nil {
		return nil, fmt.Errorf("failed to read WARP API response: %w", err)
	}
	if resp.StatusCode != http.StatusOK && resp.StatusCode != http.StatusCreated {
		return nil, fmt.Errorf("WARP API returned HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(respBody)))
	}

	var parsed warpRegisterResponse
	if err := json.Unmarshal(respBody, &parsed); err != nil {
		return nil, fmt.Errorf("failed to decode WARP response JSON: %w", err)
	}

	addrV4 := strings.TrimSpace(parsed.Config.Interface.Addresses.V4)
	if addrV4 == "" {
		addrV4 = "172.16.0.2/32"
	}
	addrV6 := strings.TrimSpace(parsed.Config.Interface.Addresses.V6)

	peerPub := "bmXOC+F1FxEMF9dyiK2H5/1SUtzH0JuVo51h2wRl3gA="
	endpoint := "engage.cloudflareclient.com:2408"
	if len(parsed.Config.Peers) > 0 {
		if p := strings.TrimSpace(parsed.Config.Peers[0].PublicKey); p != "" {
			peerPub = p
		}
		if e := strings.TrimSpace(parsed.Config.Peers[0].Endpoint.Host); e != "" {
			endpoint = e
		}
	}

	reserved := decodeWARPReservedBytes(
		parsed.ClientIdentity,
		parsed.Config.ClientIdentity,
		parsed.Config.Interface.ClientIdentity,
		parsed.Config.ClientID,
	)

	return &WARPAccount{
		PrivateKey:    kp.PrivateKey,
		PublicKey:     kp.PublicKey,
		AddressV4:     addrV4,
		AddressV6:     addrV6,
		PeerPublicKey: peerPub,
		Endpoint:      endpoint,
		Reserved:      reserved,
	}, nil
}
