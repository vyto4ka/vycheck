package reputation

import (
	"context"
	"fmt"
	"net/netip"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/vyto4ka/vycheck/internal/model"
	"github.com/vyto4ka/vycheck/internal/netx"
)

// DefaultDNSBLZones contains reputable anti-abuse DNSBLs supporting IPv4 (and key IPv6) queries.
var DefaultDNSBLZones = []string{
	"zen.spamhaus.org",
	"bl.spamcop.net",
	"b.barracudacentral.org",
	"dnsbl.sorbs.net",
	"spam.dnsbl.sorbs.net",
	"dnsbl-1.uceprotect.net",
	"dnsbl-2.uceprotect.net",
	"dnsbl.dronebl.org",
	"bl.blocklist.de",
	"all.s5h.net",
	"psbl.surriel.com",
	"db.wpbl.info",
	"ix.dnsbl.manitu.net",
	"ips.backscatterer.org",
	"rbl.interserver.net",
	"spam.dnsbl.anonmails.de",
	"bl.nordspam.com",
	"z.mailspike.net",
	"ubl.unsubscore.com",
	"dyna.spamrats.com",
	"noptr.spamrats.com",
	"spam.spamrats.com",
	"korea.services.net",
	"cbl.abuseat.org",
}

// CheckDNSBL queries DNSBL zones concurrently without external tools.
func CheckDNSBL(ctx context.Context, dns *netx.Resolver, ip netip.Addr, zones []string) *model.DNSBLSummary {
	ip = ip.Unmap()
	if !ip.IsValid() {
		return nil
	}
	if len(zones) == 0 {
		zones = DefaultDNSBLZones
	}
	rev := ReverseForDNSBL(ip)
	if rev == "" {
		return nil
	}

	var mu sync.Mutex
	checked, clean, listed := 0, 0, 0
	var listedZones []string

	sem := make(chan struct{}, 12)
	var wg sync.WaitGroup
	for _, z := range zones {
		wg.Add(1)
		go func(zone string) {
			defer wg.Done()
			select {
			case sem <- struct{}{}:
				defer func() { <-sem }()
			case <-ctx.Done():
				return
			}
			qctx, cancel := context.WithTimeout(ctx, 2500*time.Millisecond)
			defer cancel()

			addrs, err := dns.LookupA(qctx, rev+"."+zone)
			if err != nil {
				return
			}
			isHit := false
			for _, a := range addrs {
				if IsValidDNSBLHit(a) {
					isHit = true
					break
				}
			}
			mu.Lock()
			checked++
			if isHit {
				listed++
				listedZones = append(listedZones, zone)
			} else {
				clean++
			}
			mu.Unlock()
		}(z)
	}
	wg.Wait()
	sort.Strings(listedZones)

	return &model.DNSBLSummary{
		Checked: checked,
		Clean:   clean,
		Listed:  listed,
		Zones:   listedZones,
	}
}

// IsValidDNSBLHit distinguishes a real 127.0.0.x listing from 127.255.255.x open-resolver error codes.
func IsValidDNSBLHit(a netip.Addr) bool {
	a = a.Unmap()
	if !a.Is4() {
		return false
	}
	b := a.As4()
	if b[0] != 127 {
		return false
	}
	// 127.255.255.252..255 are RFC / Spamhaus / SORBS query-refused / open-resolver codes, NOT listings.
	if b[1] == 255 && b[2] == 255 {
		return false
	}
	return b[3] >= 1 && b[3] <= 127
}

// ReverseForDNSBL reverses IPv4 octets or IPv6 nibbles for DNSBL queries.
func ReverseForDNSBL(ip netip.Addr) string {
	ip = ip.Unmap()
	if !ip.IsValid() {
		return ""
	}
	if ip.Is4() {
		b := ip.As4()
		return fmt.Sprintf("%d.%d.%d.%d", b[3], b[2], b[1], b[0])
	}
	b := ip.As16()
	var sb strings.Builder
	const hex = "0123456789abcdef"
	for i := 15; i >= 0; i-- {
		if sb.Len() > 0 {
			sb.WriteByte('.')
		}
		sb.WriteByte(hex[b[i]&0x0f])
		sb.WriteByte('.')
		sb.WriteByte(hex[b[i]>>4])
	}
	return sb.String()
}
