package netx

import (
	"context"
	"fmt"
	"net/netip"
	"strconv"
	"strings"
	"sync"
)

// ASNInfo describes the autonomous system originating an IP prefix.
type ASNInfo struct {
	Number  int
	Name    string
	Country string
	Prefix  string
}

func (a ASNInfo) String() string {
	switch {
	case a.Number == 0 && a.Name == "":
		return ""
	case a.Name == "":
		return fmt.Sprintf("AS%d", a.Number)
	case a.Number == 0:
		return a.Name
	default:
		return fmt.Sprintf("AS%d %s", a.Number, a.Name)
	}
}

// ASNResolver maps IPv4/IPv6 addresses to BGP origin ASNs via Team Cymru DNS TXT records.
type ASNResolver struct {
	dns       *Resolver
	ipCache   sync.Map
	nameCache sync.Map
}

type asnIPEntry struct {
	once sync.Once
	info ASNInfo
}

type asnNameEntry struct {
	once    sync.Once
	name    string
	country string
}

// NewASNResolver constructs a cached Team Cymru ASN resolver.
func NewASNResolver(dns *Resolver) *ASNResolver {
	return &ASNResolver{dns: dns}
}

// Lookup resolves the BGP origin ASN and prefix of ip.
func (r *ASNResolver) Lookup(ctx context.Context, ip netip.Addr) ASNInfo {
	ip = ip.Unmap()
	if !IsPublicRoutable(ip) {
		return ASNInfo{}
	}
	v, _ := r.ipCache.LoadOrStore(ip, &asnIPEntry{})
	entry := v.(*asnIPEntry)
	entry.once.Do(func() {
		entry.info = r.lookupUncached(ctx, ip)
	})
	return entry.info
}

func (r *ASNResolver) lookupUncached(ctx context.Context, ip netip.Addr) ASNInfo {
	qname := CymruOriginQuery(ip)
	if qname == "" {
		return ASNInfo{}
	}
	txts, err := r.dns.LookupTXT(ctx, qname)
	if err != nil || len(txts) == 0 {
		return ASNInfo{}
	}
	// Format: "24940 | 88.198.0.0/16 | DE | ripencc | 2006-05-19"
	parts := splitPipeFields(txts[0])
	if len(parts) == 0 {
		return ASNInfo{}
	}
	var info ASNInfo
	firstASN, _, _ := strings.Cut(parts[0], " ")
	if n, err := strconv.Atoi(firstASN); err == nil {
		info.Number = n
	}
	if len(parts) > 1 {
		info.Prefix = parts[1]
	}
	if len(parts) > 2 {
		info.Country = strings.ToUpper(parts[2])
	}
	if info.Number > 0 {
		name, cc := r.describeASN(ctx, info.Number)
		info.Name = name
		if info.Country == "" {
			info.Country = cc
		}
	}
	return info
}

func (r *ASNResolver) describeASN(ctx context.Context, asn int) (string, string) {
	v, _ := r.nameCache.LoadOrStore(asn, &asnNameEntry{})
	entry := v.(*asnNameEntry)
	entry.once.Do(func() {
		txts, err := r.dns.LookupTXT(ctx, fmt.Sprintf("AS%d.asn.cymru.com", asn))
		if err != nil || len(txts) == 0 {
			return
		}
		// Format: "24940 | DE | ripencc | 2002-06-03 | HETZNER-AS, DE"
		parts := splitPipeFields(txts[0])
		if len(parts) >= 2 {
			entry.country = strings.ToUpper(parts[1])
		}
		if len(parts) >= 5 {
			name := parts[4]
			if idx := strings.LastIndex(name, ","); idx > 0 && len(name)-idx <= 4 {
				name = strings.TrimSpace(name[:idx])
			}
			entry.name = name
		}
	})
	return entry.name, entry.country
}

func splitPipeFields(s string) []string {
	raw := strings.Split(s, "|")
	for i := range raw {
		raw[i] = strings.TrimSpace(raw[i])
	}
	return raw
}

// CymruOriginQuery returns the DNS query name for Team Cymru origin lookup.
func CymruOriginQuery(ip netip.Addr) string {
	ip = ip.Unmap()
	if !ip.IsValid() {
		return ""
	}
	if ip.Is4() {
		b := ip.As4()
		return fmt.Sprintf("%d.%d.%d.%d.origin.asn.cymru.com", b[3], b[2], b[1], b[0])
	}
	b := ip.As16()
	var sb strings.Builder
	sb.Grow(84)
	const hex = "0123456789abcdef"
	for i := 15; i >= 0; i-- {
		sb.WriteByte(hex[b[i]&0x0f])
		sb.WriteByte('.')
		sb.WriteByte(hex[b[i]>>4])
		sb.WriteByte('.')
	}
	sb.WriteString("origin6.asn.cymru.com")
	return sb.String()
}

// IsPublicRoutable reports whether ip is a globally routable unicast address (excluding RFC1918, CGNAT, ULA).
func IsPublicRoutable(ip netip.Addr) bool {
	ip = ip.Unmap()
	if !ip.IsValid() || !ip.IsGlobalUnicast() || ip.IsPrivate() || ip.IsLoopback() || ip.IsLinkLocalUnicast() {
		return false
	}
	if IsCGNAT(ip) {
		return false
	}
	return true
}

// IsCGNAT reports whether ip falls inside RFC 6598 100.64.0.0/10.
func IsCGNAT(ip netip.Addr) bool {
	ip = ip.Unmap()
	if !ip.Is4() {
		return false
	}
	b := ip.As4()
	return b[0] == 100 && b[1] >= 64 && b[1] <= 127
}
