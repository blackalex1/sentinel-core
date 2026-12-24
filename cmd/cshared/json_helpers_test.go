package main

import (
	"encoding/json"
	"errors"
	"reflect"
	"testing"
)

func TestJSONFormattingHelpers(t *testing.T) {
	if got := marshalJSONString(map[string]any{"ok": true, "n": 2}); got != `{"n":2,"ok":true}` {
		t.Fatalf("marshalJSONString mismatch: %s", got)
	}

	var errResp map[string]any
	if err := json.Unmarshal([]byte(formatErrorJSON("boom")), &errResp); err != nil {
		t.Fatalf("invalid formatErrorJSON output: %v", err)
	}
	if errResp["success"] != false || errResp["error"] != "boom" {
		t.Fatalf("unexpected formatErrorJSON payload: %+v", errResp)
	}

	var errOnly map[string]string
	if err := json.Unmarshal([]byte(formatErrOnlyJSON("bad req")), &errOnly); err != nil {
		t.Fatalf("invalid formatErrOnlyJSON output: %v", err)
	}
	if errOnly["error"] != "bad req" {
		t.Fatalf("unexpected formatErrOnlyJSON payload: %+v", errOnly)
	}

	if got := formatOptionalJSON(map[string]int{"a": 1}, true); got != "" {
		t.Fatalf("expected empty string when isNil=true, got %q", got)
	}
	if got := formatOptionalJSON(map[string]int{"a": 1}, false); got != `{"a":1}` {
		t.Fatalf("unexpected formatOptionalJSON output: %q", got)
	}

	var valErr map[string]any
	if err := json.Unmarshal([]byte(formatValidationRespJSON("", errors.New("invalid ip"))), &valErr); err != nil {
		t.Fatalf("invalid error validation JSON: %v", err)
	}
	if valErr["valid"] != false || valErr["error"] != "invalid ip" {
		t.Fatalf("unexpected validation error JSON: %+v", valErr)
	}

	var valOK map[string]any
	if err := json.Unmarshal([]byte(formatValidationRespJSON("192.0.2.1", nil)), &valOK); err != nil {
		t.Fatalf("invalid ok validation JSON: %v", err)
	}
	if valOK["valid"] != true || valOK["normalized"] != "192.0.2.1" {
		t.Fatalf("unexpected validation ok JSON: %+v", valOK)
	}
}

func TestUnmarshalHelpers(t *testing.T) {
	type sampleReq struct {
		Host string `json:"host"`
		Port int    `json:"port"`
	}

	req, errJSON, ok := unmarshalReqGo[sampleReq](`{"host":"example.com","port":443}`)
	if !ok || errJSON != "" || req.Host != "example.com" || req.Port != 443 {
		t.Fatalf("unmarshalReqGo valid failed: req=%+v errJSON=%q ok=%v", req, errJSON, ok)
	}

	_, errJSON, ok = unmarshalReqGo[sampleReq](`{bad`)
	if ok {
		t.Fatal("expected unmarshalReqGo to fail on invalid JSON")
	}
	var errMap map[string]any
	if err := json.Unmarshal([]byte(errJSON), &errMap); err != nil || errMap["success"] != false || errMap["error"] == "" {
		t.Fatalf("unexpected unmarshalReqGo error JSON: %q", errJSON)
	}

	_, errOnlyJSON, ok := unmarshalReqErrOnlyGo[sampleReq](`{bad`)
	if ok {
		t.Fatal("expected unmarshalReqErrOnlyGo to fail on invalid JSON")
	}
	var errOnlyMap map[string]any
	if err := json.Unmarshal([]byte(errOnlyJSON), &errOnlyMap); err != nil || errOnlyMap["error"] == "" {
		t.Fatalf("unexpected unmarshalReqErrOnlyGo error JSON: %q", errOnlyJSON)
	}
	if _, hasSuccess := errOnlyMap["success"]; hasSuccess {
		t.Fatalf("errOnly response must not include success key: %q", errOnlyJSON)
	}

	_, valErrJSON, ok := unmarshalValidationGo[sampleReq](`{bad`)
	if ok {
		t.Fatal("expected unmarshalValidationGo to fail on invalid JSON")
	}
	var valMap map[string]any
	if err := json.Unmarshal([]byte(valErrJSON), &valMap); err != nil || valMap["valid"] != false || valMap["error"] == "" {
		t.Fatalf("unexpected unmarshalValidationGo error JSON: %q", valErrJSON)
	}

	dst := sampleReq{Host: "default", Port: 80}
	if optErr, optOK := unmarshalOptionalReqGo("  \t\n ", &dst); !optOK || optErr != "" || dst.Host != "default" {
		t.Fatalf("expected blank optional input to keep defaults, got dst=%+v err=%q ok=%v", dst, optErr, optOK)
	}
	if optErr, optOK := unmarshalOptionalReqGo(`{"host":"override","port":8443}`, &dst); !optOK || optErr != "" || dst.Host != "override" || dst.Port != 8443 {
		t.Fatalf("unexpected optional override result: dst=%+v err=%q ok=%v", dst, optErr, optOK)
	}
	if optErr, optOK := unmarshalOptionalReqGo(`{broken`, &dst); optOK || optErr == "" {
		t.Fatalf("expected invalid optional JSON to fail, got err=%q ok=%v", optErr, optOK)
	}
}

func TestValidateHostPortAddr(t *testing.T) {
	validCases := []string{
		"",
		"   ",
		"127.0.0.1:9090",
		"[::1]:10085",
		"localhost:65535",
		" 192.0.2.10:1 ",
	}
	for _, tc := range validCases {
		if !validateHostPortAddr(tc) {
			t.Errorf("expected validateHostPortAddr(%q) = true", tc)
		}
	}

	invalidCases := []string{
		"127.0.0.1",
		"127.0.0.1:0",
		"127.0.0.1:65536",
		"127.0.0.1:-1",
		"127.0.0.1:abc",
		"127.0.0.1:9090;id",
		"127.0.0.1:9090|cat",
		"127.0.0.1:9090`id`",
		"127.0.0.1:9090$HOME",
		"127.0.0.1:9090\nid",
		"127.0.0.1:9090\x00",
	}
	for _, tc := range invalidCases {
		if validateHostPortAddr(tc) {
			t.Errorf("expected validateHostPortAddr(%q) = false", tc)
		}
	}
}

func TestParseProxyListInputAndHexDecode(t *testing.T) {
	gotJSON := parseProxyListInput(`["vless://a", "trojan://b"]`)
	if !reflect.DeepEqual(gotJSON, []string{"vless://a", "trojan://b"}) {
		t.Fatalf("unexpected JSON proxy list: %v", gotJSON)
	}

	rawLines := "\n# comment line\n  vless://one  \n\n# another\n  ss://two\n"
	gotLines := parseProxyListInput(rawLines)
	if !reflect.DeepEqual(gotLines, []string{"vless://one", "ss://two"}) {
		t.Fatalf("unexpected line proxy list: %v", gotLines)
	}

	decoded, err := hexDecode("0xde ad be ef")
	if err != nil || !reflect.DeepEqual(decoded, []byte{0xde, 0xad, 0xbe, 0xef}) {
		t.Fatalf("hexDecode valid mismatch: decoded=%x err=%v", decoded, err)
	}
	if _, err := hexDecode("zz"); err == nil {
		t.Fatal("expected error for invalid hex input")
	}
}
