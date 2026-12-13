package i18n

// DictRU and DictEN provide package-level access to the Russian and English translation maps.
var (
	DictRU = ruTranslations
	DictEN = enTranslations
	dictRU = ruTranslations
	dictEN = enTranslations
)

// GetDictionary returns a copy or view of the translation map for the specified locale.
func GetDictionary(loc Locale) map[string]string {
	localeMutex.RLock()
	defer localeMutex.RUnlock()
	if dict, ok := translations[normalizeLocaleCode(string(loc))]; ok {
		return dict
	}
	return translations[LocaleEN]
}

// GetAllKeys returns all unique keys across all loaded dictionaries.
func GetAllKeys() []string {
	localeMutex.RLock()
	defer localeMutex.RUnlock()
	keySet := make(map[string]bool)
	for _, dict := range translations {
		for k := range dict {
			keySet[k] = true
		}
	}
	keys := make([]string, 0, len(keySet))
	for k := range keySet {
		keys = append(keys, k)
	}
	return keys
}
