package mtr

// Target defines a network destination for hop-by-hop ASN path tracing.
type Target struct {
	ID      string
	Name    string
	Group   string // global, telegram, ru
	Host    string
	ASN     int
	Port    int
	Anycast bool
	MinSet  bool // included in quick min-mode snapshot
}

// TransitASNs maps major global Tier-1 and EU<->RU backbone transit ASNs.
var TransitASNs = map[int]string{
	3356:  "Lumen (Level3)",
	1299:  "Arelion (Telia)",
	174:   "Cogent",
	3257:  "GTT",
	2914:  "NTT",
	6939:  "Hurricane Electric",
	6453:  "Tata",
	6461:  "Zayo",
	3491:  "PCCW",
	6762:  "Sparkle (Seabone)",
	5511:  "Orange",
	1273:  "Vodafone",
	3320:  "Deutsche Telekom",
	9002:  "RETN",
	20764: "Rascom",
	50952: "DATAIX / GlobalNet",
	31133: "MegaFon Backbone",
	20485: "TransTeleCom (TTK)",
}

// Catalog returns all targets for med/full modes; MinTargets filters MinSet=true.
func Catalog() []Target {
	return []Target{
		// Global / EU CDNs, Clouds & AI
		{ID: "cloudflare", Name: "Cloudflare Edge", Group: "global", Host: "1.1.1.1", ASN: 13335, Port: 443, Anycast: true, MinSet: true},
		{ID: "google", Name: "Google", Group: "global", Host: "8.8.8.8", ASN: 15169, Port: 443, Anycast: true, MinSet: true},
		{ID: "youtube_ggc", Name: "YouTube / GGC", Group: "global", Host: "redirector.googlevideo.com", ASN: 15169, Port: 443},
		{ID: "aws", Name: "AWS CloudFront", Group: "global", Host: "d1.awsstatic.com", ASN: 16509, Port: 443},
		{ID: "akamai", Name: "Akamai CDN", Group: "global", Host: "www.akamai.com", ASN: 20940, Port: 443},
		{ID: "fastly", Name: "Fastly CDN", Group: "global", Host: "www.fastly.com", ASN: 54113, Port: 443, Anycast: true},
		{ID: "apple", Name: "Apple", Group: "global", Host: "apple.com", ASN: 714, Port: 443},
		{ID: "github", Name: "GitHub / Azure", Group: "global", Host: "github.com", ASN: 8075, Port: 443},
		{ID: "steam_fra", Name: "Valve / Steam (EU)", Group: "global", Host: "cache1-fra1.steamcontent.com", ASN: 32590, Port: 443, MinSet: true},
		{ID: "instagram", Name: "Meta / Instagram", Group: "global", Host: "www.instagram.com", ASN: 32934, Port: 443, MinSet: true},
		{ID: "discord", Name: "Discord Gateway", Group: "global", Host: "gateway.discord.gg", ASN: 13335, Port: 443, Anycast: true},
		{ID: "openai", Name: "OpenAI API", Group: "global", Host: "api.openai.com", ASN: 13335, Port: 443, Anycast: true, MinSet: true},
		{ID: "anthropic", Name: "Anthropic Claude", Group: "global", Host: "claude.ai", ASN: 399358, Port: 443, Anycast: true},

		// Telegram Data Centers (DC1..DC5 across all 3 Telegram ASNs)
		{ID: "tg_dc1", Name: "Telegram DC1 (Miami)", Group: "telegram", Host: "149.154.175.50", ASN: 59930, Port: 443},
		{ID: "tg_dc2", Name: "Telegram DC2 (Amsterdam)", Group: "telegram", Host: "149.154.167.51", ASN: 62041, Port: 443, MinSet: true},
		{ID: "tg_dc3", Name: "Telegram DC3 (Miami)", Group: "telegram", Host: "149.154.175.100", ASN: 59930, Port: 443},
		{ID: "tg_dc4", Name: "Telegram DC4 (Amsterdam)", Group: "telegram", Host: "149.154.167.91", ASN: 62041, Port: 443},
		{ID: "tg_dc5", Name: "Telegram DC5 (Singapore)", Group: "telegram", Host: "91.108.56.130", ASN: 62014, Port: 443},

		// Russian Backbone & Major Eyeball Networks (reverse path to VPN users in RU)
		{ID: "ru_yandex", Name: "Yandex (RU)", Group: "ru", Host: "77.88.8.8", ASN: 13238, Port: 443, Anycast: true, MinSet: true},
		{ID: "ru_vk_selectel", Name: "VK / Selectel (RU)", Group: "ru", Host: "vk.com", ASN: 47764, Port: 443, MinSet: true},
		{ID: "ru_rostelecom", Name: "Rostelecom (RU)", Group: "ru", Host: "rt.ru", ASN: 12389, Port: 443},
		{ID: "ru_mts", Name: "MTS (RU)", Group: "ru", Host: "mskst.st.mtsws.net", ASN: 8359, Port: 3333},
		{ID: "ru_ertelecom", Name: "ER-Telecom / Dom.ru (RU)", Group: "ru", Host: "st.spb.ertelecom.ru", ASN: 9049, Port: 5201},
		{ID: "ru_ttk", Name: "TTK (RU)", Group: "ru", Host: "speed-nn.vtt.net", ASN: 20485, Port: 5201},
	}
}

// TargetsForMode returns the subset of targets for min vs med/full, adapting literals for IPv6 when needed.
func TargetsForMode(minimal bool, isV6 bool) []Target {
	all := Catalog()
	var out []Target
	for _, t := range all {
		if minimal && !t.MinSet {
			continue
		}
		if isV6 {
			switch t.ID {
			case "cloudflare":
				t.Host = "2606:4700:4700::1111"
			case "google":
				t.Host = "2001:4860:4860::8888"
			case "ru_yandex":
				t.Host = "2a02:6b8::feed:0ff"
			case "tg_dc1":
				t.Host = "2001:b28:f23d:f001::a"
			case "tg_dc2":
				t.Host = "2001:67c:4e8:f002::a"
			case "tg_dc3":
				t.Host = "2001:b28:f23d:f003::a"
			case "tg_dc4":
				t.Host = "2001:67c:4e8:f004::a"
			case "tg_dc5":
				t.Host = "2001:b28:f23f:f005::a"
			}
		}
		out = append(out, t)
	}
	return out
}
