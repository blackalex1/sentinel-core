package common

import (
	"fmt"
	"strings"
	"unicode"
)

// SanitizeRuleSetTag validates that a rule-set tag contains only safe identifier characters ([A-Za-z0-9_-])
// so rule_set.initial_path can never escape the rules directory via path traversal.
func SanitizeRuleSetTag(tag string) (string, error) {
	trimmed := strings.TrimSpace(tag)
	if trimmed == "" {
		return "", fmt.Errorf("rule-set tag cannot be empty")
	}
	for _, r := range trimmed {
		isAlphaNum := (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9')
		if !isAlphaNum && r != '-' && r != '_' {
			return "", fmt.Errorf("unsafe character %q in rule-set tag %q", r, tag)
		}
	}
	return trimmed, nil
}

// IsWindowsDriveAbs reports whether p is an absolute Windows drive-letter path.
func IsWindowsDriveAbs(p string) bool {
	return len(p) >= 3 && unicode.IsLetter(rune(p[0])) && p[1] == ':' && (p[2] == '\\' || p[2] == '/')
}

// ResolveSingBoxDataPath resolves a relative Sing-box data path (such as cache.db or rules/<tag>.srs)
// against an optional validated absolute workDir, rejecting traversal, UNC paths, and control characters.
func ResolveSingBoxDataPath(workDir string, relParts ...string) (string, error) {
	cleanRel := make([]string, 0, len(relParts))
	for _, part := range relParts {
		trimmed := strings.TrimSpace(part)
		if trimmed == "" || trimmed == "." || trimmed == ".." || strings.ContainsAny(trimmed, "/\\\x00\r\n") {
			return "", fmt.Errorf("invalid relative path segment %q", part)
		}
		cleanRel = append(cleanRel, trimmed)
	}

	w := strings.TrimSpace(workDir)
	if w == "" {
		return strings.Join(cleanRel, "/"), nil
	}

	if strings.ContainsAny(w, "\x00\r\n`|;&$\"'") {
		return "", fmt.Errorf("invalid characters in sing-box workDir %q", workDir)
	}
	if strings.HasPrefix(w, "\\\\") || strings.HasPrefix(w, "//") {
		return "", fmt.Errorf("network UNC paths are not allowed for sing-box workDir: %q", workDir)
	}
	if !strings.HasPrefix(w, "/") && !IsWindowsDriveAbs(w) {
		return "", fmt.Errorf("sing-box workDir must be an absolute path: %q", workDir)
	}

	rawSegments := strings.FieldsFunc(w, func(r rune) bool { return r == '/' || r == '\\' })
	for _, seg := range rawSegments {
		if seg == "." || seg == ".." {
			return "", fmt.Errorf("path traversal segment %q is not allowed in sing-box workDir: %q", seg, workDir)
		}
	}

	sep := "/"
	if IsWindowsDriveAbs(w) && strings.Contains(w, "\\") {
		sep = "\\"
	}
	trimmedBase := strings.TrimRight(w, "/\\")
	if trimmedBase == "" && strings.HasPrefix(w, "/") {
		return "/" + strings.Join(cleanRel, "/"), nil
	}
	return trimmedBase + sep + strings.Join(cleanRel, sep), nil
}
