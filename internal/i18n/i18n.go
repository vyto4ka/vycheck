package i18n

import "strings"

// Lang identifies the UI language.
type Lang string

const (
	RU Lang = "ru"
	EN Lang = "en"
)

// ParseLang normalizes a language flag. Defaults to Russian.
func ParseLang(s string) (Lang, bool) {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "", "ru", "rus", "russian":
		return RU, true
	case "en", "eng", "english":
		return EN, true
	default:
		return "", false
	}
}

// Airport describes an IATA location used by CDN edge mapping.
type Airport struct {
	Country string
	City    string
}

var iataTable = map[string]Airport{
	"AMS": {"NL", "Amsterdam"},
	"ARN": {"SE", "Stockholm"},
	"ATH": {"GR", "Athens"},
	"ATL": {"US", "Atlanta"},
	"BCN": {"ES", "Barcelona"},
	"BEG": {"RS", "Belgrade"},
	"BER": {"DE", "Berlin"},
	"BKK": {"TH", "Bangkok"},
	"BOM": {"IN", "Mumbai"},
	"BRU": {"BE", "Brussels"},
	"BTS": {"SK", "Bratislava"},
	"BUD": {"HU", "Budapest"},
	"CDG": {"FR", "Paris"},
	"CPH": {"DK", "Copenhagen"},
	"dfw": {"US", "Dallas"},
	"DFW": {"US", "Dallas"},
	"DME": {"RU", "Moscow"},
	"DOH": {"QA", "Doha"},
	"DUB": {"IE", "Dublin"},
	"DUS": {"DE", "Dusseldorf"},
	"DXB": {"AE", "Dubai"},
	"EWR": {"US", "Newark"},
	"EVN": {"AM", "Yerevan"},
	"FCO": {"IT", "Rome"},
	"FRA": {"DE", "Frankfurt"},
	"gru": {"BR", "Sao Paulo"},
	"GRU": {"BR", "Sao Paulo"},
	"GVA": {"CH", "Geneva"},
	"GYD": {"AZ", "Baku"},
	"HAM": {"DE", "Hamburg"},
	"HEL": {"FI", "Helsinki"},
	"HKG": {"HK", "Hong Kong"},
	"IAD": {"US", "Ashburn"},
	"ICN": {"KR", "Seoul"},
	"IST": {"TR", "Istanbul"},
	"JFK": {"US", "New York"},
	"KBP": {"UA", "Kyiv"},
	"KIV": {"MD", "Chisinau"},
	"KJA": {"RU", "Krasnoyarsk"},
	"KRR": {"RU", "Krasnodar"},
	"KZN": {"RU", "Kazan"},
	"LAX": {"US", "Los Angeles"},
	"LCA": {"CY", "Larnaca"},
	"LED": {"RU", "Saint Petersburg"},
	"LHR": {"GB", "London"},
	"LIS": {"PT", "Lisbon"},
	"LJU": {"SI", "Ljubljana"},
	"LON": {"GB", "London"},
	"LUX": {"LU", "Luxembourg"},
	"MAD": {"ES", "Madrid"},
	"MAN": {"GB", "Manchester"},
	"MIA": {"US", "Miami"},
	"MIL": {"IT", "Milan"},
	"MRS": {"FR", "Marseille"},
	"MSQ": {"BY", "Minsk"},
	"MUC": {"DE", "Munich"},
	"MXP": {"IT", "Milan"},
	"NQZ": {"KZ", "Astana"},
	"NRT": {"JP", "Tokyo"},
	"ORD": {"US", "Chicago"},
	"OSL": {"NO", "Oslo"},
	"OTP": {"RO", "Bucharest"},
	"OVB": {"RU", "Novosibirsk"},
	"PAR": {"FR", "Paris"},
	"PRG": {"CZ", "Prague"},
	"RIX": {"LV", "Riga"},
	"ROV": {"RU", "Rostov-on-Don"},
	"SEA": {"US", "Seattle"},
	"SIN": {"SG", "Singapore"},
	"SJC": {"US", "San Jose"},
	"SOF": {"BG", "Sofia"},
	"STO": {"SE", "Stockholm"},
	"SVO": {"RU", "Moscow"},
	"SVX": {"RU", "Yekaterinburg"},
	"SYD": {"AU", "Sydney"},
	"TAS": {"UZ", "Tashkent"},
	"TBS": {"GE", "Tbilisi"},
	"TLL": {"EE", "Tallinn"},
	"TLV": {"IL", "Tel Aviv"},
	"TPE": {"TW", "Taipei"},
	"VIE": {"AT", "Vienna"},
	"VKO": {"RU", "Moscow"},
	"VNO": {"LT", "Vilnius"},
	"WAW": {"PL", "Warsaw"},
	"YYZ": {"CA", "Toronto"},
	"ZAG": {"HR", "Zagreb"},
	"ZRH": {"CH", "Zurich"},
	"ALA": {"KZ", "Almaty"},
	"FRU": {"KG", "Bishkek"},
	"GOJ": {"RU", "Nizhny Novgorod"},
	"KUF": {"RU", "Samara"},
}

// LookupIATA resolves a 3-letter IATA airport code.
func LookupIATA(code string) (Airport, bool) {
	a, ok := iataTable[strings.ToUpper(strings.TrimSpace(code))]
	return a, ok
}

var alpha3ToAlpha2 = map[string]string{
	"AFG": "AF", "ALB": "AL", "ARE": "AE", "ARG": "AR", "ARM": "AM", "AUS": "AU", "AUT": "AT", "AZE": "AZ",
	"BEL": "BE", "BGR": "BG", "BHR": "BH", "BIH": "BA", "BLR": "BY", "BRA": "BR", "CAN": "CA", "CHE": "CH",
	"CHL": "CL", "CHN": "CN", "COL": "CO", "CUB": "CU", "CYP": "CY", "CZE": "CZ", "DEU": "DE", "DNK": "DK",
	"EGY": "EG", "ESP": "ES", "EST": "EE", "FIN": "FI", "FRA": "FR", "GBR": "GB", "GEO": "GE", "GRC": "GR",
	"HKG": "HK", "HRV": "HR", "HUN": "HU", "IDN": "ID", "IND": "IN", "IRL": "IE", "IRN": "IR", "IRQ": "IQ",
	"ISL": "IS", "ISR": "IL", "ITA": "IT", "JPN": "JP", "KAZ": "KZ", "KGZ": "KG", "KOR": "KR", "KWT": "KW",
	"LTU": "LT", "LUX": "LU", "LVA": "LV", "MDA": "MD", "MEX": "MX", "MKD": "MK", "MLT": "MT", "MNE": "ME",
	"MNG": "MN", "MYS": "MY", "NLD": "NL", "NOR": "NO", "NZL": "NZ", "PAK": "PK", "PER": "PE", "PHL": "PH",
	"POL": "PL", "PRK": "KP", "PRT": "PT", "QAT": "QA", "ROU": "RO", "RUS": "RU", "SAU": "SA", "SGP": "SG",
	"SRB": "RS", "SVK": "SK", "SVN": "SI", "SWE": "SE", "SYR": "SY", "THA": "TH", "TJK": "TJ", "TKM": "TM",
	"TUR": "TR", "TWN": "TW", "UKR": "UA", "USA": "US", "UZB": "UZ", "VEN": "VE", "VNM": "VN", "ZAF": "ZA",
}

var englishCountryToISO2 = map[string]string{
	"germany": "DE", "netherlands": "NL", "the netherlands": "NL", "finland": "FI", "united states": "US",
	"russia": "RU", "russian federation": "RU", "united kingdom": "GB", "france": "FR", "sweden": "SE",
	"poland": "PL", "austria": "AT", "switzerland": "CH", "latvia": "LV", "lithuania": "LT", "estonia": "EE",
	"kazakhstan": "KZ", "turkey": "TR", "türkiye": "TR", "armenia": "AM", "georgia": "GE", "serbia": "RS",
	"czechia": "CZ", "czech republic": "CZ", "romania": "RO", "bulgaria": "BG", "spain": "ES", "italy": "IT",
	"ireland": "IE", "norway": "NO", "denmark": "DK", "belgium": "BE", "luxembourg": "LU", "canada": "CA",
	"japan": "JP", "singapore": "SG", "hong kong": "HK", "south korea": "KR", "united arab emirates": "AE",
	"cyprus": "CY", "moldova": "MD", "ukraine": "UA", "belarus": "BY", "uzbekistan": "UZ", "kyrgyzstan": "KG",
	"iceland": "IS", "portugal": "PT", "hungary": "HU", "slovakia": "SK", "slovenia": "SI", "croatia": "HR",
	"india": "IN", "brazil": "BR", "australia": "AU", "israel": "IL", "china": "CN", "taiwan": "TW",
}

// NormalizeCountry converts an ISO-2, ISO-3, or English country name into uppercase ISO-2.
func NormalizeCountry(s string) string {
	s = strings.TrimSpace(s)
	if s == "" {
		return ""
	}
	upper := strings.ToUpper(s)
	if len(upper) == 2 && upper[0] >= 'A' && upper[0] <= 'Z' && upper[1] >= 'A' && upper[1] <= 'Z' {
		if upper == "UK" {
			return "GB"
		}
		return upper
	}
	if len(upper) == 3 {
		if iso2, ok := alpha3ToAlpha2[upper]; ok {
			return iso2
		}
	}
	lower := strings.ToLower(s)
	if iso2, ok := englishCountryToISO2[lower]; ok {
		return iso2
	}
	return ""
}

var countryNamesRU = map[string]string{
	"DE": "Германия", "NL": "Нидерланды", "FI": "Финляндия", "RU": "Россия", "US": "США",
	"GB": "Великобритания", "FR": "Франция", "SE": "Швеция", "PL": "Польша", "AT": "Австрия",
	"CH": "Швейцария", "LV": "Латвия", "LT": "Литва", "EE": "Эстония", "KZ": "Казахстан",
	"TR": "Турция", "AM": "Армения", "GE": "Грузия", "RS": "Сербия", "CZ": "Чехия",
	"RO": "Румыния", "BG": "Болгария", "ES": "Испания", "IT": "Италия", "IE": "Ирландия",
	"NO": "Норвегия", "DK": "Дания", "BE": "Бельгия", "LU": "Люксембург", "CA": "Канада",
	"JP": "Япония", "SG": "Сингапур", "HK": "Гонконг", "KR": "Южная Корея", "AE": "ОАЭ",
	"CY": "Кипр", "MD": "Молдова", "UA": "Украина", "BY": "Беларусь", "UZ": "Узбекистан",
	"KG": "Кыргызстан", "IS": "Исландия", "PT": "Португалия", "HU": "Венгрия", "SK": "Словакия",
}

var countryNamesEN = map[string]string{
	"DE": "Germany", "NL": "Netherlands", "FI": "Finland", "RU": "Russia", "US": "United States",
	"GB": "United Kingdom", "FR": "France", "SE": "Sweden", "PL": "Poland", "AT": "Austria",
	"CH": "Switzerland", "LV": "Latvia", "LT": "Lithuania", "EE": "Estonia", "KZ": "Kazakhstan",
	"TR": "Turkey", "AM": "Armenia", "GE": "Georgia", "RS": "Serbia", "CZ": "Czechia",
	"RO": "Romania", "BG": "Bulgaria", "ES": "Spain", "IT": "Italy", "IE": "Ireland",
	"NO": "Norway", "DK": "Denmark", "BE": "Belgium", "LU": "Luxembourg", "CA": "Canada",
	"JP": "Japan", "SG": "Singapore", "HK": "Hong Kong", "KR": "South Korea", "AE": "UAE",
	"CY": "Cyprus", "MD": "Moldova", "UA": "Ukraine", "BY": "Belarus", "UZ": "Uzbekistan",
	"KG": "Kyrgyzstan", "IS": "Iceland", "PT": "Portugal", "HU": "Hungary", "SK": "Slovakia",
}

// CountryLabel formats "DE (Германия)" or "DE (Germany)".
func CountryLabel(lang Lang, cc string) string {
	cc = strings.ToUpper(strings.TrimSpace(cc))
	if cc == "" {
		if lang == EN {
			return "unknown"
		}
		return "неизвестно"
	}
	if lang == EN {
		if n, ok := countryNamesEN[cc]; ok {
			return cc + " (" + n + ")"
		}
		return cc
	}
	if n, ok := countryNamesRU[cc]; ok {
		return cc + " (" + n + ")"
	}
	return cc
}
