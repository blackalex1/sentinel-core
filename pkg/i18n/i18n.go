package i18n

import (
	"embed"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
)

//go:embed locales/*.json
var embeddedLocalesFS embed.FS

// Locale represents a language code (e.g., "ru", "en").
type Locale string

const (
	LocaleRU Locale = "ru"
	LocaleEN Locale = "en"
)

var (
	currentLocale = LocaleRU
	localeMutex   sync.RWMutex

	ruTranslations = make(map[string]string)
	enTranslations = make(map[string]string)
	translations   = map[Locale]map[string]string{
		LocaleRU: ruTranslations,
		LocaleEN: enTranslations,
	}
)

func init() {
	if err := loadEmbeddedLocales(); err != nil {
		panic(fmt.Sprintf("failed to load embedded i18n locales: %v", err))
	}
	if dir := ResolveDefaultLocalesDir(); dir != "" {
		_ = LoadLocalesDir(dir)
	}
	if lang := ResolveLocaleFromEnv(); lang != "" {
		SetLocale(Locale(lang))
	} else {
		SetLocale(LocaleRU)
	}
}

func dirHasLocaleJSON(dir string) bool {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return false
	}
	for _, e := range entries {
		if !e.IsDir() && strings.HasSuffix(strings.ToLower(e.Name()), ".json") {
			return true
		}
	}
	return false
}

// ResolveDefaultLocalesDir locates the panel's locales directory via env or relative to the executable/cwd.
func ResolveDefaultLocalesDir() string {
	if envDir := strings.TrimSpace(os.Getenv("SENTINEL_LOCALES_DIR")); envDir != "" {
		return envDir
	}
	var candidates []string
	if exePath, err := os.Executable(); err == nil && exePath != "" {
		exeDir := filepath.Dir(exePath)
		candidates = append(candidates,
			filepath.Join(exeDir, "..", "locales"),
			filepath.Join(exeDir, "locales"),
		)
	}
	candidates = append(candidates, "locales", filepath.Join("..", "locales"))
	for _, cand := range candidates {
		abs, err := filepath.Abs(cand)
		if err != nil {
			continue
		}
		if dirHasLocaleJSON(abs) {
			return abs
		}
	}
	return ""
}

// ResolveLocaleFromEnv resolves requested language code from panel/core environment variables.
func ResolveLocaleFromEnv() string {
	for _, key := range []string{"SENTINEL_LANGUAGE", "SENTINEL_LANG", "PANEL_LANG", "BOT_LANGUAGE"} {
		if v := strings.TrimSpace(os.Getenv(key)); v != "" {
			return v
		}
	}
	return ""
}

func loadEmbeddedLocales() error {
	entries, err := embeddedLocalesFS.ReadDir("locales")
	if err != nil {
		return err
	}
	for _, entry := range entries {
		if entry.IsDir() || !strings.HasSuffix(strings.ToLower(entry.Name()), ".json") {
			continue
		}
		raw, err := embeddedLocalesFS.ReadFile("locales/" + entry.Name())
		if err != nil {
			return err
		}
		langCode := strings.ToLower(strings.TrimSuffix(entry.Name(), filepath.Ext(entry.Name())))
		if err := applyLocaleJSONLocked(Locale(langCode), raw); err != nil {
			return fmt.Errorf("%s: %w", entry.Name(), err)
		}
	}
	return nil
}

// LoadLocalesDir loads or overrides core translations from JSON files inside dir.
// Supports both flat maps ({"KEY": "val"}) and full panel bundles ({"core": {"KEY": "val"}}).
func LoadLocalesDir(dir string) error {
	cleanDir := strings.TrimSpace(dir)
	if cleanDir == "" {
		return nil
	}
	entries, err := os.ReadDir(cleanDir)
	if err != nil {
		return err
	}
	localeMutex.Lock()
	defer localeMutex.Unlock()
	for _, entry := range entries {
		if entry.IsDir() || !strings.HasSuffix(strings.ToLower(entry.Name()), ".json") {
			continue
		}
		raw, err := os.ReadFile(filepath.Join(cleanDir, entry.Name()))
		if err != nil {
			return err
		}
		langCode := strings.ToLower(strings.TrimSuffix(entry.Name(), filepath.Ext(entry.Name())))
		if err := applyLocaleJSONLocked(Locale(langCode), raw); err != nil {
			return fmt.Errorf("%s: %w", entry.Name(), err)
		}
	}
	return nil
}

func applyLocaleJSONLocked(loc Locale, raw []byte) error {
	var parsed map[string]any
	if err := json.Unmarshal(raw, &parsed); err != nil {
		return err
	}
	if coreSection, ok := parsed["core"].(map[string]any); ok {
		return mergeStringMapLocked(loc, coreSection)
	}
	return mergeStringMapLocked(loc, parsed)
}

func mergeStringMapLocked(loc Locale, entries map[string]any) error {
	dst, ok := translations[loc]
	if !ok {
		dst = make(map[string]string, len(entries))
		translations[loc] = dst
	}
	for k, v := range entries {
		if s, ok := v.(string); ok {
			dst[k] = s
		}
	}
	return nil
}

func normalizeLocaleCode(raw string) Locale {
	clean := strings.ToLower(strings.TrimSpace(raw))
	if clean == "" {
		return ""
	}
	if idx := strings.IndexAny(clean, "-_"); idx > 0 {
		if _, exists := translations[Locale(clean)]; !exists {
			clean = clean[:idx]
		}
	}
	return Locale(clean)
}

// SetLocale sets the global default locale for the core.
func SetLocale(loc Locale) {
	localeMutex.Lock()
	defer localeMutex.Unlock()
	norm := normalizeLocaleCode(string(loc))
	if norm == "" {
		currentLocale = LocaleRU
		return
	}
	if _, ok := translations[norm]; ok {
		currentLocale = norm
		return
	}
	currentLocale = LocaleRU
}

// GetLocale returns the current global locale.
func GetLocale() Locale {
	localeMutex.RLock()
	defer localeMutex.RUnlock()
	return currentLocale
}

// T translates a key using the given locale (falling back to English if locale/key is missing).
func T(loc Locale, key string, args ...interface{}) string {
	localeMutex.RLock()
	norm := normalizeLocaleCode(string(loc))
	if norm == "" {
		norm = currentLocale
	}
	dict, ok := translations[norm]
	if !ok {
		dict = translations[LocaleEN]
	}
	template, found := dict[key]
	if !found || template == "" {
		if fallbackDict, hasEn := translations[LocaleEN]; hasEn {
			if fb, hasKey := fallbackDict[key]; hasKey {
				template = fb
			}
		}
	}
	localeMutex.RUnlock()

	if template == "" {
		return key
	}
	if len(args) > 0 {
		return fmt.Sprintf(template, args...)
	}
	return template
}

// TGlobal translates a key using the current global locale.
func TGlobal(key string, args ...interface{}) string {
	return T(GetLocale(), key, args...)
}
