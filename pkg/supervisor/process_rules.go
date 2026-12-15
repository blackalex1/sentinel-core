package supervisor

import (
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"

	sbrouting "github.com/blackalex1/sentinel-core/pkg/compiler/singbox/routing"
	"github.com/blackalex1/sentinel-core/pkg/i18n"
)

// Minimal valid 17-byte compiled sing-box binary rule-set (.srs)
// Magic bytes: SRS\x01 + zlib-compressed empty rule list.
var emptySrsStub = []byte{0x53, 0x52, 0x53, 0x01, 0x78, 0xda, 0x62, 0x00, 0x04, 0x00, 0x00, 0xff, 0xff, 0x00, 0x01, 0x00, 0x01}

// resolveSingboxWorkDir returns the safest runtime working directory for Sing-box data files
// (cache.db and rules/*.srs): explicit absolute cache_file directory -> config dir -> binDir fallback.
func resolveSingboxWorkDir(configPath, binDir string) string {
	fallback := binDir
	if strings.TrimSpace(configPath) != "" {
		if absCfg, err := filepath.Abs(configPath); err == nil {
			fallback = filepath.Dir(absCfg)
		} else {
			fallback = filepath.Dir(configPath)
		}
		if data, err := os.ReadFile(configPath); err == nil {
			var parsed struct {
				Experimental struct {
					CacheFile struct {
						Path string `json:"path"`
					} `json:"cache_file"`
				} `json:"experimental"`
			}
			if json.Unmarshal(data, &parsed) == nil {
				raw := strings.TrimSpace(parsed.Experimental.CacheFile.Path)
				if raw != "" && !strings.ContainsAny(raw, "\x00\r\n") &&
					!strings.HasPrefix(raw, "\\\\") && !strings.HasPrefix(raw, "//") &&
					!strings.Contains(raw, "..") {
					clean := filepath.Clean(raw)
					if filepath.IsAbs(clean) {
						candDir := filepath.Dir(clean)
						if candDir != "" && candDir != "." {
							_ = os.MkdirAll(candDir, 0755)
							return candDir
						}
					}
				}
			}
		}
	}
	return fallback
}

// safeRulePath sanitizes and restricts rule-set target filepaths strictly to workDir.
// Prevents path traversal vulnerabilities (CWE-22) like writing to /etc or system folders.
func safeRulePath(initialPath, workDir string) (string, bool) {
	if initialPath == "" || strings.ContainsRune(initialPath, '\x00') ||
		strings.HasPrefix(initialPath, "\\\\") || strings.HasPrefix(initialPath, "//") {
		return "", false
	}
	clean := filepath.Clean(initialPath)
	var target string
	if filepath.IsAbs(clean) {
		rel, err := filepath.Rel(workDir, clean)
		if err != nil || strings.HasPrefix(rel, "..") {
			target = filepath.Join(workDir, filepath.Base(clean))
		} else {
			target = clean
		}
	} else {
		target = filepath.Join(workDir, clean)
		rel, err := filepath.Rel(workDir, target)
		if err != nil || strings.HasPrefix(rel, "..") {
			target = filepath.Join(workDir, filepath.Base(clean))
		}
	}

	ext := strings.ToLower(filepath.Ext(target))
	if ext != ".srs" && ext != ".json" && ext != ".db" {
		return "", false
	}
	return target, true
}

// isSafePrefetchURL ensures candidate URLs do not target cloud metadata endpoints or private LAN/loopback (SSRF protection).
func isSafePrefetchURL(rawURL string) bool {
	parsed, err := url.Parse(rawURL)
	if err != nil || (parsed.Scheme != "http" && parsed.Scheme != "https") {
		return false
	}
	host := parsed.Hostname()
	if host == "" {
		return false
	}
	lowerHost := strings.ToLower(host)
	if lowerHost == "metadata.google.internal" || lowerHost == "metadata.goog" || lowerHost == "instance-data" || lowerHost == "localhost" {
		return false
	}
	ip := net.ParseIP(host)
	if ip != nil {
		if ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() {
			return false
		}
		if v4 := ip.To4(); v4 != nil {
			if v4[0] == 100 && (v4[1]&0xC0) == 64 {
				return false
			}
			if v4[0] == 169 && v4[1] == 254 {
				return false
			}
		}
	}
	return true
}

// ensureSingboxRuleStubs ensures that all local rule-set files referenced by initial_path
// exist on disk before sing-box starts or validates config.
func ensureSingboxRuleStubs(configPath, binDir string) {
	if configPath == "" {
		return
	}
	data, err := os.ReadFile(configPath)
	if err != nil {
		return
	}
	var parsed struct {
		Route struct {
			RuleSet []struct {
				InitialPath string `json:"initial_path"`
			} `json:"rule_set"`
		} `json:"route"`
	}
	if err := json.Unmarshal(data, &parsed); err != nil {
		return
	}
	for _, rs := range parsed.Route.RuleSet {
		targetPath, ok := safeRulePath(rs.InitialPath, binDir)
		if !ok || targetPath == "" {
			continue
		}
		if _, err := os.Stat(targetPath); os.IsNotExist(err) {
			_ = os.MkdirAll(filepath.Dir(targetPath), 0755)
			_ = os.WriteFile(targetPath, emptySrsStub, 0644)
			log.Printf("[sentinel-core] %s", i18n.TGlobal("LOG_RULES_STUB_CREATED", filepath.Base(targetPath)))
		}
	}
}

// prefetchRuleSets asynchronously downloads full binary .srs files in the background
// to replace the 17-byte stubs on disk with real rules once network connectivity is available.
func prefetchRuleSets(configPath, binDir string) {
	if configPath == "" {
		return
	}
	data, err := os.ReadFile(configPath)
	if err != nil {
		return
	}
	var parsed struct {
		Route struct {
			RuleSet []struct {
				InitialPath string `json:"initial_path"`
				URL         string `json:"url"`
			} `json:"rule_set"`
		} `json:"route"`
		Outbounds []struct {
			Tag  string `json:"tag"`
			Type string `json:"type"`
		} `json:"outbounds"`
		Experimental struct {
			ClashAPI struct {
				ExternalController string `json:"external_controller"`
			} `json:"clash_api"`
		} `json:"experimental"`
	}
	if err := json.Unmarshal(data, &parsed); err != nil {
		return
	}

	client := &http.Client{
		Timeout: 10 * time.Second,
	}

	activeMirror := sbrouting.GetActiveRuleMirror()
	hasMissingRules := false

	for _, rs := range parsed.Route.RuleSet {
		targetPath, ok := safeRulePath(rs.InitialPath, binDir)
		if !ok || targetPath == "" {
			continue
		}

		// Only download if it's currently a stub (<= 17 bytes) or missing
		if !prefetchSingleRuleSet(client, activeMirror, targetPath, rs.URL) {
			hasMissingRules = true
		}
	}

	if hasMissingRules && parsed.Experimental.ClashAPI.ExternalController != "" {
		log.Printf("[sentinel-core] %s", i18n.TGlobal("LOG_RULES_DIRECT_MIRRORS_BLOCKED"))
		var proxyTags []string
		for _, ob := range parsed.Outbounds {
			if ob.Tag != "" && ob.Tag != "direct" && ob.Tag != "block" && ob.Type != "direct" && ob.Type != "block" {
				proxyTags = append(proxyTags, ob.Tag)
			}
		}
		if len(proxyTags) > 0 {
			log.Printf("[sentinel-core] %s", i18n.TGlobal("LOG_RULES_PROBING_OUTBOUNDS", len(proxyTags)))
			time.Sleep(2 * time.Second)
			workingOutbound := sbrouting.ProbeOutboundsViaClashAPI(
				parsed.Experimental.ClashAPI.ExternalController,
				proxyTags,
				activeMirror.ProbeURL,
				3*time.Second,
			)
			if workingOutbound != "" {
				log.Printf("[sentinel-core] %s", i18n.TGlobal("LOG_RULES_OUTBOUND_VERIFIED", workingOutbound, activeMirror.Name))
			}
		}
	}
}

func prefetchSingleRuleSet(client *http.Client, activeMirror sbrouting.RuleMirror, targetPath, customURL string) bool {
	st, err := os.Stat(targetPath)
	if err == nil && st.Size() > int64(len(emptySrsStub)) {
		return true
	}

	baseFileName := filepath.Base(targetPath)
	ruleTag := strings.TrimSuffix(baseFileName, ".srs")
	isGeoIP := strings.HasPrefix(ruleTag, "geoip-")

	var urlsToTry []string
	if customURL != "" && isSafePrefetchURL(customURL) {
		urlsToTry = append(urlsToTry, customURL)
	}
	if isGeoIP {
		urlsToTry = append(urlsToTry, fmt.Sprintf(activeMirror.GeoipPattern, ruleTag))
	} else {
		urlsToTry = append(urlsToTry, fmt.Sprintf(activeMirror.GeositePattern, ruleTag))
	}
	for _, m := range sbrouting.DefaultMirrors {
		if isGeoIP {
			urlsToTry = append(urlsToTry, fmt.Sprintf(m.GeoipPattern, ruleTag))
		} else {
			urlsToTry = append(urlsToTry, fmt.Sprintf(m.GeositePattern, ruleTag))
		}
	}

	for _, u := range urlsToTry {
		if !isSafePrefetchURL(u) {
			continue
		}
		resp, err := client.Get(u)
		if err != nil || resp.StatusCode != http.StatusOK {
			if resp != nil && resp.Body != nil {
				_ = resp.Body.Close()
			}
			continue
		}
		content, err := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		if err == nil && len(content) > len(emptySrsStub) && len(content) > 4 && string(content[:3]) == "SRS" {
			_ = os.WriteFile(targetPath, content, 0644)
			log.Printf("[sentinel-core] %s", i18n.TGlobal("LOG_RULES_DOWNLOADED_SUCCESS", ruleTag, len(content)))
			return true
		}
	}

	log.Printf("[sentinel-core] %s", i18n.TGlobal("LOG_RULES_USING_SAFE_STUB", ruleTag))
	return false
}

var defaultSingboxRuleNames = []string{
	"geosite-category-ru",
	"geosite-vk",
	"geosite-yandex",
	"geosite-category-ads-all",
	"geoip-ru",
	"geosite-mailru",
	"geosite-category-gov-ru",
}

// PrepareSingboxRules initializes valid .srs rule stubs for either a compiled Sing-box config or default rule set,
// and optionally prefetches real rules asynchronously from configured mirrors.
func PrepareSingboxRules(configPath, workDir string, prefetch bool) int {
	cleanCfg := strings.TrimSpace(configPath)
	resolvedWorkDir := strings.TrimSpace(workDir)
	if resolvedWorkDir == "" && cleanCfg != "" {
		resolvedWorkDir = resolveSingboxWorkDir(cleanCfg, "")
	}

	if cleanCfg != "" {
		ensureSingboxRuleStubs(cleanCfg, resolvedWorkDir)
		if prefetch {
			go prefetchRuleSets(cleanCfg, resolvedWorkDir)
		}
		return 1
	}

	if resolvedWorkDir == "" {
		return 0
	}
	rulesDir := resolvedWorkDir
	if filepath.Base(rulesDir) != "rules" {
		rulesDir = filepath.Join(rulesDir, "rules")
	}
	_ = os.MkdirAll(rulesDir, 0755)
	count := 0
	var targets []string
	for _, name := range defaultSingboxRuleNames {
		targetPath, ok := safeRulePath(name+".srs", rulesDir)
		if !ok || targetPath == "" {
			continue
		}
		if _, err := os.Stat(targetPath); os.IsNotExist(err) {
			_ = os.WriteFile(targetPath, emptySrsStub, 0644)
		}
		targets = append(targets, targetPath)
		count++
	}
	if prefetch && len(targets) > 0 {
		go func(paths []string) {
			client := &http.Client{Timeout: 10 * time.Second}
			activeMirror := sbrouting.GetActiveRuleMirror()
			for _, p := range paths {
				prefetchSingleRuleSet(client, activeMirror, p, "")
			}
		}(targets)
	}
	return count
}
