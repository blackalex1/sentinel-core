package main

import (
	"encoding/hex"
	"encoding/json"
	"net"
	"strconv"
	"strings"
)

const successResponseJSON = `{"success": true}`

func marshalJSONString(v any) string {
	b, _ := json.Marshal(v)
	return string(b)
}

func formatErrorJSON(msg string) string {
	return marshalJSONString(map[string]any{"success": false, "error": msg})
}

func formatErrOnlyJSON(msg string) string {
	return marshalJSONString(map[string]string{"error": msg})
}

func formatOptionalJSON(v any, isNil bool) string {
	if isNil {
		return ""
	}
	return marshalJSONString(v)
}

func formatValidationRespJSON(norm string, err error) string {
	if err != nil {
		return marshalJSONString(map[string]any{"valid": false, "error": err.Error()})
	}
	return marshalJSONString(map[string]any{"valid": true, "normalized": norm})
}

func unmarshalWithErrFormatter[T any](raw string, errFmt func(string) string) (T, string, bool) {
	var req T
	if err := json.Unmarshal([]byte(raw), &req); err != nil {
		return req, errFmt(err.Error()), false
	}
	return req, "", true
}

func unmarshalReqGo[T any](raw string) (T, string, bool) {
	return unmarshalWithErrFormatter[T](raw, formatErrorJSON)
}

func unmarshalReqErrOnlyGo[T any](raw string) (T, string, bool) {
	return unmarshalWithErrFormatter[T](raw, formatErrOnlyJSON)
}

func unmarshalValidationGo[T any](raw string) (T, string, bool) {
	return unmarshalWithErrFormatter[T](raw, func(msg string) string {
		return formatValidationRespJSON("", jsonErrorText{msg: msg})
	})
}

type jsonErrorText struct {
	msg string
}

func (e jsonErrorText) Error() string {
	return e.msg
}

func unmarshalOptionalReqGo[T any](raw string, dst *T) (string, bool) {
	if strings.TrimSpace(raw) == "" {
		return "", true
	}
	if err := json.Unmarshal([]byte(raw), dst); err != nil {
		return formatErrorJSON(err.Error()), false
	}
	return "", true
}

func parseProxyListInput(raw string) []string {
	var proxies []string
	if err := json.Unmarshal([]byte(raw), &proxies); err == nil {
		return proxies
	}
	for _, line := range strings.Split(raw, "\n") {
		if l := strings.TrimSpace(line); l != "" && !strings.HasPrefix(l, "#") {
			proxies = append(proxies, l)
		}
	}
	return proxies
}

func validateHostPortAddr(raw string) bool {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return true
	}
	if strings.ContainsAny(raw, "\x00\r\n`|;&$") {
		return false
	}
	_, portStr, err := net.SplitHostPort(trimmed)
	if err != nil {
		return false
	}
	p, err := strconv.Atoi(portStr)
	return err == nil && p > 0 && p <= 65535
}

func hexDecode(s string) ([]byte, error) {
	s = strings.TrimPrefix(s, "0x")
	s = strings.ReplaceAll(s, " ", "")
	return hex.DecodeString(s)
}
