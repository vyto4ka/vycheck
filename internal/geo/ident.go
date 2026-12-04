package geo

import (
	"context"
	"net/netip"
	"strings"
	"sync"
	"time"

	"github.com/vyto4ka/vycheck/internal/detect"
	"github.com/vyto4ka/vycheck/internal/model"
	"github.com/vyto4ka/vycheck/internal/netx"
)

var identEndpoints = []struct {
	url   string
	trace bool
}{
	{"https://www.cloudflare.com/cdn-cgi/trace", true},
	{"https://ident.me", false},
	{"https://api64.ipify.org", false},
	{"https://icanhazip.com", false},
}

// DiscoverPublicIP finds the host's public IPv4 or IPv6 exit address.
func DiscoverPublicIP(ctx context.Context, stack *netx.Stack, f netx.Family) (netip.Addr, bool) {
	cctx, cancel := context.WithTimeout(ctx, 4500*time.Millisecond)
	defer cancel()

	type res struct {
		ip netip.Addr
	}
	ch := make(chan res, len(identEndpoints))

	var wg sync.WaitGroup
	for _, ep := range identEndpoints {
		wg.Add(1)
		go func(url string, isTrace bool) {
			defer wg.Done()
			resp, err := stack.Do(cctx, f, netx.Request{
				URL:           url,
				CustomTimeout: 3500 * time.Millisecond,
				MaxBytes:      4096,
			})
			if err != nil || resp.Status != 200 {
				return
			}
			raw := strings.TrimSpace(resp.Text())
			if isTrace {
				raw = parseTraceField(raw, "ip")
			}
			ip, err := netip.ParseAddr(raw)
			if err != nil {
				return
			}
			ip = ip.Unmap()
			if (f == netx.V4 && ip.Is4()) || (f == netx.V6 && ip.Is6()) {
				ch <- res{ip: ip}
			}
		}(ep.url, ep.trace)
	}

	go func() {
		wg.Wait()
		close(ch)
	}()

	for r := range ch {
		if r.ip.IsValid() {
			return r.ip, true
		}
	}
	return netip.Addr{}, false
}

// BuildIdentity populates PTR, BGP ASN, prefix, and NAT status for publicIP.
func BuildIdentity(ctx context.Context, stack *netx.Stack, f netx.Family, publicIP netip.Addr, mask bool) model.IdentityInfo {
	info := model.IdentityInfo{
		IP: publicIP.String(),
	}
	if mask {
		info.MaskedIP = netx.MaskIP(info.IP)
	}

	localIP, _ := detect.LocalOutboundIP(f)
	if localIP.IsValid() {
		info.LocalIP = localIP.String()
		if localIP != publicIP {
			info.NATDetected = true
		}
	}

	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		cctx, cancel := context.WithTimeout(ctx, 3*time.Second)
		defer cancel()
		info.PTR = stack.DNS().LookupPTR(cctx, publicIP)
	}()
	go func() {
		defer wg.Done()
		cctx, cancel := context.WithTimeout(ctx, 3500*time.Millisecond)
		defer cancel()
		asn := stack.ASN().Lookup(cctx, publicIP)
		info.ASN = asn.Number
		info.ASName = asn.Name
		info.ASCountry = asn.Country
		info.BGPPrefix = asn.Prefix
	}()
	wg.Wait()
	return info
}

func parseTraceField(body, key string) string {
	for _, line := range strings.Split(body, "\n") {
		if k, v, ok := strings.Cut(strings.TrimSpace(line), "="); ok && k == key {
			return strings.TrimSpace(v)
		}
	}
	return ""
}
