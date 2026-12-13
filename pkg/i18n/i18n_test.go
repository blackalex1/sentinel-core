package i18n

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

func TestSetAndGetLocale(t *testing.T) {
	SetLocale(LocaleEN)
	if GetLocale() != LocaleEN {
		t.Errorf("expected LocaleEN, got: %s", GetLocale())
	}

	SetLocale(LocaleRU)
	if GetLocale() != LocaleRU {
		t.Errorf("expected LocaleRU, got: %s", GetLocale())
	}

	// Unknown locale defaults to RU
	SetLocale(Locale("unknown"))
	if GetLocale() != LocaleRU {
		t.Errorf("expected unknown locale to default to LocaleRU, got: %s", GetLocale())
	}
}

func TestT_Translations_And_Formatting(t *testing.T) {
	// 1. Russian
	resRu := T(LocaleRU, "HEALTH_CHECK_PASSED")
	if resRu == "" || resRu == "HEALTH_CHECK_PASSED" {
		t.Fatalf("expected translation for HEALTH_CHECK_PASSED in RU, got: %s", resRu)
	}

	// 2. English
	resEn := T(LocaleEN, "HEALTH_CHECK_PASSED")
	if resEn == "" || resEn == "HEALTH_CHECK_PASSED" {
		t.Fatalf("expected translation for HEALTH_CHECK_PASSED in EN, got: %s", resEn)
	}

	// 3. Formatted arguments
	resFormatted := T(LocaleRU, "HEALTH_PORT_OCCUPIED_SIMPLE", 10808)
	if !strings.Contains(resFormatted, "10808") {
		t.Errorf("expected formatted string to contain port 10808, got: %s", resFormatted)
	}

	resFormattedEn := T(LocaleEN, "HEALTH_PORT_OCCUPIED_SIMPLE", 8080)
	if !strings.Contains(resFormattedEn, "8080") {
		t.Errorf("expected formatted string to contain port 8080, got: %s", resFormattedEn)
	}
}

func TestT_Fallbacks(t *testing.T) {
	SetLocale(LocaleRU)

	// Empty locale defaults to global (RU)
	resEmptyLoc := T("", "HEALTH_CHECK_PASSED")
	if resEmptyLoc == "" || resEmptyLoc == "HEALTH_CHECK_PASSED" {
		t.Errorf("expected translation with empty locale, got: %s", resEmptyLoc)
	}

	// Unknown locale falls back to EN
	resUnknownLoc := T("de", "HEALTH_CHECK_PASSED")
	if resUnknownLoc == "" || resUnknownLoc == "HEALTH_CHECK_PASSED" {
		t.Errorf("expected translation with unknown locale, got: %s", resUnknownLoc)
	}

	// Key missing completely returns raw key
	rawKey := T(LocaleRU, "TOTALLY_NON_EXISTENT_KEY_12345")
	if rawKey != "TOTALLY_NON_EXISTENT_KEY_12345" {
		t.Errorf("expected raw key fallback, got: %s", rawKey)
	}
}

func TestTGlobal(t *testing.T) {
	SetLocale(LocaleEN)
	msgEn := TGlobal("HEALTH_CHECK_PASSED")

	SetLocale(LocaleRU)
	msgRu := TGlobal("HEALTH_CHECK_PASSED")

	if msgEn == msgRu {
		t.Errorf("expected different translations for EN and RU, got en=%s ru=%s", msgEn, msgRu)
	}
}

func TestDictionaries_StrictParity(t *testing.T) {
	if len(ruTranslations) == 0 {
		t.Fatalf("expected non-empty ruTranslations")
	}
	if len(enTranslations) == 0 {
		t.Fatalf("expected non-empty enTranslations")
	}

	if len(ruTranslations) != len(enTranslations) {
		t.Errorf("translation map size mismatch: RU has %d keys, EN has %d keys", len(ruTranslations), len(enTranslations))
	}

	// Format specifier extraction regex (%s, %d, %v, %f, etc.)
	specifierRegex := regexp.MustCompile(`%[-+0-9.]*[a-zA-Z]`)

	// Check every key in RU exists in EN
	for k, ruVal := range ruTranslations {
		if strings.TrimSpace(ruVal) == "" {
			t.Errorf("empty translation in RU for key: %s", k)
		}
		enVal, exists := enTranslations[k]
		if !exists {
			t.Errorf("key '%s' present in RU but missing in EN", k)
			continue
		}
		if strings.TrimSpace(enVal) == "" {
			t.Errorf("empty translation in EN for key: %s", k)
		}

		// Verify matching format specifier counts
		ruSpecs := specifierRegex.FindAllString(ruVal, -1)
		enSpecs := specifierRegex.FindAllString(enVal, -1)
		if len(ruSpecs) != len(enSpecs) {
			t.Errorf("format specifiers count mismatch for key '%s': RU has %v, EN has %v", k, ruSpecs, enSpecs)
		}
	}

	// Check every key in EN exists in RU
	for k := range enTranslations {
		if _, exists := ruTranslations[k]; !exists {
			t.Errorf("key '%s' present in EN but missing in RU", k)
		}
	}
}

func TestDictionaries_AliasesAndHelpers(t *testing.T) {
	if len(DictRU) != len(ruTranslations) || len(dictRU) != len(ruTranslations) {
		t.Errorf("DictRU / dictRU alias mismatch")
	}
	if len(DictEN) != len(enTranslations) || len(dictEN) != len(enTranslations) {
		t.Errorf("DictEN / dictEN alias mismatch")
	}

	dictFromHelperRU := GetDictionary(LocaleRU)
	if len(dictFromHelperRU) != len(ruTranslations) {
		t.Errorf("GetDictionary(LocaleRU) failed")
	}

	dictFromHelperEN := GetDictionary(LocaleEN)
	if len(dictFromHelperEN) != len(enTranslations) {
		t.Errorf("GetDictionary(LocaleEN) failed")
	}

	keys := GetAllKeys()
	if len(keys) != len(ruTranslations) {
		t.Errorf("GetAllKeys() expected %d keys, got %d", len(ruTranslations), len(keys))
	}
}

func TestResolveLocaleFromEnv(t *testing.T) {
	t.Setenv("SENTINEL_LANGUAGE", "")
	t.Setenv("SENTINEL_LANG", "")
	t.Setenv("PANEL_LANG", "")
	t.Setenv("BOT_LANGUAGE", "")
	if got := ResolveLocaleFromEnv(); got != "" {
		t.Fatalf("expected empty locale when unset, got %q", got)
	}

	t.Setenv("BOT_LANGUAGE", "en")
	if got := ResolveLocaleFromEnv(); got != "en" {
		t.Errorf("expected BOT_LANGUAGE fallback 'en', got %q", got)
	}

	t.Setenv("PANEL_LANG", "ru")
	if got := ResolveLocaleFromEnv(); got != "ru" {
		t.Errorf("expected PANEL_LANG 'ru' over BOT_LANGUAGE, got %q", got)
	}

	t.Setenv("SENTINEL_LANG", "en_US")
	if got := ResolveLocaleFromEnv(); got != "en_US" {
		t.Errorf("expected SENTINEL_LANG 'en_US' over PANEL_LANG, got %q", got)
	}

	t.Setenv("SENTINEL_LANGUAGE", "en")
	if got := ResolveLocaleFromEnv(); got != "en" {
		t.Errorf("expected SENTINEL_LANGUAGE 'en' highest priority, got %q", got)
	}
}

func TestResolveDefaultLocalesDir_AndLoadPanelBundle(t *testing.T) {
	origLocale := GetLocale()
	defer func() {
		localeMutex.Lock()
		translations = map[Locale]map[string]string{
			LocaleRU: {},
			LocaleEN: {},
		}
		localeMutex.Unlock()
		_ = loadEmbeddedLocales()
		SetLocale(origLocale)
	}()

	tmpDir := t.TempDir()
	locDir := filepath.Join(tmpDir, "locales")
	if err := os.MkdirAll(locDir, 0o755); err != nil {
		t.Fatalf("mkdir locales: %v", err)
	}

	ruBundle := `{"nav": {"dash": "Панель"}, "core": {"HEALTH_CHECK_PASSED": "Панель RU OK"}}`
	enBundle := `{"nav": {"dash": "Dashboard"}, "core": {"HEALTH_CHECK_PASSED": "Panel EN OK"}}`
	if err := os.WriteFile(filepath.Join(locDir, "ru.json"), []byte(ruBundle), 0o600); err != nil {
		t.Fatalf("write ru.json: %v", err)
	}
	if err := os.WriteFile(filepath.Join(locDir, "en.json"), []byte(enBundle), 0o600); err != nil {
		t.Fatalf("write en.json: %v", err)
	}

	// Explicit SENTINEL_LOCALES_DIR takes precedence
	t.Setenv("SENTINEL_LOCALES_DIR", locDir)
	if got := ResolveDefaultLocalesDir(); got != locDir {
		t.Errorf("expected SENTINEL_LOCALES_DIR=%q, got %q", locDir, got)
	}

	// Empty env + cwd ./locales discovery
	t.Setenv("SENTINEL_LOCALES_DIR", "")
	t.Chdir(tmpDir)
	gotDir := ResolveDefaultLocalesDir()
	if gotDir == "" {
		t.Errorf("expected non-empty locales dir resolved from cwd")
	}

	if err := LoadLocalesDir(locDir); err != nil {
		t.Fatalf("LoadLocalesDir failed: %v", err)
	}

	SetLocale(LocaleEN)
	if got := TGlobal("HEALTH_CHECK_PASSED"); got != "Panel EN OK" {
		t.Errorf("expected panel bundle override 'Panel EN OK', got %q", got)
	}
	SetLocale(LocaleRU)
	if got := TGlobal("HEALTH_CHECK_PASSED"); got != "Панель RU OK" {
		t.Errorf("expected panel bundle override 'Панель RU OK', got %q", got)
	}
	// Non-core sections like 'nav' must not pollute core keys
	if got := T(LocaleEN, "dash"); got != "dash" {
		t.Errorf("expected non-core key 'dash' not loaded into core dict, got %q", got)
	}
}
