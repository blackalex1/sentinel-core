package adapter

import (
	"encoding/json"
	"fmt"
	"strconv"
	"strings"

	"github.com/blackalex1/sentinel-core/pkg/ast"
	"github.com/blackalex1/sentinel-core/pkg/crypto"
)

// RawDBNode represents a generic database record for a proxy node.
type RawDBNode struct {
	ID         string                 `json:"id,omitempty"`
	Name       string                 `json:"name,omitempty"`
	Protocol   string                 `json:"protocol"`
	Address    string                 `json:"address"`
	Port       interface{}            `json:"port"` // Can be int or string in some DBs
	Transport  string                 `json:"transport,omitempty"`
	Security   string                 `json:"security,omitempty"`
	Parameters interface{}            `json:"parameters,omitempty"` // Can be map[string]interface{} OR encrypted string
	Extra      map[string]interface{} `json:"extra,omitempty"`
}

// IngestDBNode parses and converts a raw database record into a normalized ast.ServerProfile.
// If the parameters payload is encrypted with AEAD (enc:v1:aes-gcm:), it is automatically decrypted using vault.
func IngestDBNode(raw *RawDBNode, vault *crypto.Vault) (*ast.ServerProfile, error) {
	if raw == nil {
		return nil, fmt.Errorf("raw DB node cannot be nil")
	}

	profile := &ast.ServerProfile{
		ID:        raw.ID,
		Name:      raw.Name,
		Protocol:  strings.ToLower(strings.TrimSpace(raw.Protocol)),
		Address:   strings.TrimSpace(raw.Address),
		Transport: strings.ToLower(strings.TrimSpace(raw.Transport)),
		Security:  strings.ToLower(strings.TrimSpace(raw.Security)),
		Extra:     make(map[string]interface{}),
	}

	// 1. Parse Port
	switch p := raw.Port.(type) {
	case int:
		profile.Port = p
	case float64:
		profile.Port = int(p)
	case string:
		parsedPort, err := strconv.Atoi(strings.TrimSpace(p))
		if err != nil {
			return nil, fmt.Errorf("invalid port string '%s': %w", p, err)
		}
		profile.Port = parsedPort
	default:
		return nil, fmt.Errorf("missing or invalid port format")
	}

	// 2. Resolve Parameters (Decryption if encrypted)
	var paramsMap map[string]interface{}

	if raw.Parameters != nil {
		switch paramVal := raw.Parameters.(type) {
		case string:
			paramStr := strings.TrimSpace(paramVal)
			if crypto.IsEncrypted(paramStr) {
				if vault == nil {
					return nil, fmt.Errorf("node '%s' has encrypted parameters, but no crypto vault / master secret was provided", profile.Name)
				}
				decrypted, err := vault.DecryptMap(paramStr)
				if err != nil {
					return nil, fmt.Errorf("failed to decrypt parameters for node '%s': %w", profile.Name, err)
				}
				paramsMap = decrypted
			} else if strings.HasPrefix(paramStr, "{") {
				// Raw JSON string in DB
				if err := json.Unmarshal([]byte(paramStr), &paramsMap); err != nil {
					return nil, fmt.Errorf("failed to parse JSON parameters for node '%s': %w", profile.Name, err)
				}
			}
		case map[string]interface{}:
			paramsMap = paramVal
		}
	}

	// 3. Map parameters to ServerProfile fields
	if paramsMap != nil {
		mapParametersToProfile(profile, paramsMap)
	}

	profile.Normalize()

	if err := profile.Validate(); err != nil {
		return nil, err
	}

	return profile, nil
}

// IngestFromJSON parses a JSON string containing a RawDBNode.
func IngestFromJSON(jsonStr string, vault *crypto.Vault) (*ast.ServerProfile, error) {
	var raw RawDBNode
	if err := json.Unmarshal([]byte(jsonStr), &raw); err != nil {
		return nil, fmt.Errorf("failed to parse RawDBNode JSON: %w", err)
	}
	return IngestDBNode(&raw, vault)
}
