package main

import (
	"fmt"
	"strings"

	"github.com/blackalex1/sentinel-core/pkg/geo"
	"github.com/blackalex1/sentinel-core/pkg/i18n"
)

func main() {
	fmt.Println("==================================================")
	fmt.Println(i18n.TGlobal("CLI_GEO_TITLE"))
	fmt.Println("==================================================")

	rep, err := geo.InspectGeoFiles("data/geosite.dat", "data/geoip.dat")
	if err != nil {
		fmt.Print(i18n.TGlobal("CLI_GEO_READ_ERR", err))
		return
	}

	fmt.Print(i18n.TGlobal("CLI_GEO_GEOSITE_HDR", float64(rep.GeositeBytes)/(1024*1024)))
	fmt.Print(i18n.TGlobal("CLI_GEO_GEOSITE_CNT", len(rep.GeositeCategories)))

	fmt.Println(i18n.TGlobal("CLI_GEO_CAT_SEC"))
	printFiltered(rep.GeositeCategories, func(tag string) bool {
		return strings.Contains(tag, "ads") || strings.Contains(tag, "malware") || strings.Contains(tag, "phishing") || strings.Contains(tag, "cryptominers") || strings.Contains(tag, "porn") || tag == "adaway"
	})

	fmt.Println(i18n.TGlobal("CLI_GEO_CAT_RU"))
	printFiltered(rep.GeositeCategories, func(tag string) bool {
		return strings.Contains(tag, "gov-ru") || tag == "ru" || tag == "yandex" || tag == "vk" || tag == "mailru" || tag == "sberbank" || tag == "tinkoff" || tag == "ozon" || tag == "wildberries" || tag == "rutracker" || tag == "2gis" || tag == "avito"
	})

	fmt.Println(i18n.TGlobal("CLI_GEO_CAT_AI"))
	printFiltered(rep.GeositeCategories, func(tag string) bool {
		return strings.Contains(tag, "openai") || strings.Contains(tag, "anthropic") || strings.Contains(tag, "claude") || strings.Contains(tag, "bard") || strings.Contains(tag, "chatgpt") || strings.Contains(tag, "perplexity") || strings.Contains(tag, "midjourney")
	})

	fmt.Println(i18n.TGlobal("CLI_GEO_CAT_STREAM"))
	printFiltered(rep.GeositeCategories, func(tag string) bool {
		return tag == "youtube" || tag == "netflix" || tag == "spotify" || tag == "twitch" || tag == "tiktok" || tag == "instagram" || tag == "twitter" || tag == "facebook" || tag == "discord" || tag == "telegram"
	})

	fmt.Println(i18n.TGlobal("CLI_GEO_CAT_TECH"))
	printFiltered(rep.GeositeCategories, func(tag string) bool {
		return tag == "google" || tag == "apple" || tag == "microsoft" || tag == "github" || tag == "cloudflare" || tag == "amazon" || tag == "steam" || tag == "epicgames"
	})

	fmt.Print(i18n.TGlobal("CLI_GEO_GEOIP_HDR", float64(rep.GeoIPBytes)/(1024*1024)))
	fmt.Print(i18n.TGlobal("CLI_GEO_GEOIP_CNT", len(rep.GeoIPCountries)))

	fmt.Println(i18n.TGlobal("CLI_GEO_GEOIP_SEC"))
	for _, g := range rep.GeoIPCountries {
		code := strings.ToLower(g.CountryCode)
		if code == "ru" || code == "private" || code == "telegram" || code == "cloudflare" || code == "google" || code == "netflix" || code == "facebook" || code == "twitter" || code == "us" || code == "de" || code == "nl" || code == "kz" || code == "by" || code == "ua" {
			fmt.Print(i18n.TGlobal("CLI_GEO_GEOIP_ROW", code, g.CIDRCount))
		}
	}
}

func printFiltered(categories []geo.CategoryInfo, match func(string) bool) {
	count := 0
	for _, c := range categories {
		tagLower := strings.ToLower(c.Tag)
		if match(tagLower) {
			sample := ""
			if len(c.SampleItems) > 0 {
				n := len(c.SampleItems)
				if n > 3 {
					n = 3
				}
				sample = i18n.TGlobal("CLI_GEO_EXAMPLES", strings.Join(c.SampleItems[:n], ", "))
			}
			fmt.Print(i18n.TGlobal("CLI_GEO_GEOSITE_ROW", tagLower, c.DomainCount, sample))
			count++
		}
	}
	if count == 0 {
		fmt.Println(i18n.TGlobal("CLI_GEO_NO_MATCHES"))
	}
}
