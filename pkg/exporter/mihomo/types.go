package mihomo

import (
	"bytes"
	"encoding/json"

	"github.com/blackalex1/sentinel-core/pkg/common"
)

// ClientShareRequest describes inbound, client, and host context needed to build
// both a share URI link and a Mihomo (Clash Meta) proxy configuration.
type ClientShareRequest struct {
	Inbound          map[string]any `json:"inbound"`
	Client           map[string]any `json:"client"`
	Host             string         `json:"host"`
	DefaultCertPath  string         `json:"defaultCertPath,omitempty"`
	HysteriaCertPath string         `json:"hysteriaCertPath,omitempty"`
	HysteriaKeyPath  string         `json:"hysteriaKeyPath,omitempty"`
	SSLCertPath      string         `json:"sslCertPath,omitempty"`
}

// ClientShareResult contains the generated share URI(s) and Mihomo proxy structures.
type ClientShareResult struct {
	Success     bool           `json:"success"`
	Links       []string       `json:"links"`
	MihomoProxy map[string]any `json:"mihomoProxy"`
	MihomoYAML  string         `json:"mihomoYaml"`
	Error       string         `json:"error,omitempty"`
}

// DecodeClientShareRequest decodes JSON payload while preserving integer numbers cleanly.
func DecodeClientShareRequest(raw []byte) (*ClientShareRequest, error) {
	dec := json.NewDecoder(bytes.NewReader(bytes.TrimSpace(raw)))
	dec.UseNumber()
	var req ClientShareRequest
	if err := dec.Decode(&req); err != nil {
		return nil, err
	}
	return &req, nil
}

func asMap(v any) map[string]any {
	return common.AsMapPreserveNumbers(v)
}

func asSlice(v any) []any {
	return common.AsSlice(v)
}

func toStr(v any) string {
	return common.ToStr(v)
}

func toInt(v any, def int) int {
	return common.ToInt(v, def)
}

func toBool(v any) bool {
	b, _ := common.ToBool(v)
	return b
}

func firstNonEmptyStr(vals ...any) string {
	return common.FirstNonEmptyAnyStr(vals...)
}

func parseStrList(v any) []string {
	return common.ExtractScalarStringList(v)
}
