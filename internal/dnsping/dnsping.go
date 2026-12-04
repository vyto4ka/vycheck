package dnsping

import (
	"context"
	"math"
	"net"
	"net/netip"
	"sync"
	"time"

	"golang.org/x/net/dns/dnsmessage"

	"github.com/vyto4ka/vycheck/internal/model"
	"github.com/vyto4ka/vycheck/internal/netx"
)

// Target defines a popular DNS resolver across IPv4 and IPv6.
type Target struct {
	ID      string
	Name    string
	V4      string
	V6      string
	DoTHost string
	ProbeQN string
}

// DefaultTargets returns major anycast and regional RU DNS resolvers for dual-stack ping.
func DefaultTargets() []Target {
	return []Target{
		{ID: "cloudflare", Name: "Cloudflare", V4: "1.1.1.1", V6: "2606:4700:4700::1111", DoTHost: "cloudflare-dns.com", ProbeQN: "cloudflare.com"},
		{ID: "google", Name: "Google DNS", V4: "8.8.8.8", V6: "2001:4860:4860::8888", DoTHost: "dns.google", ProbeQN: "google.com"},
		{ID: "quad9", Name: "Quad9", V4: "9.9.9.9", V6: "2620:fe::fe", DoTHost: "dns.quad9.net", ProbeQN: "quad9.net"},
		{ID: "opendns", Name: "Cisco OpenDNS", V4: "208.67.222.222", V6: "2620:119:35::35", DoTHost: "dns.opendns.com", ProbeQN: "opendns.com"},
		{ID: "adguard", Name: "AdGuard DNS", V4: "94.140.14.14", V6: "2a10:50c0::ad1:ff", DoTHost: "unfiltered.adguard-dns.com", ProbeQN: "adguard.com"},
		{ID: "yandex", Name: "Yandex DNS (RU)", V4: "77.88.8.8", V6: "2a02:6b8::feed:0ff", DoTHost: "common.dot.dns.yandex.net", ProbeQN: "ya.ru"},
	}
}

// Run benchmarks DNS resolvers across enabled families (IPv4 and/or IPv6).
func Run(ctx context.Context, stack *netx.Stack, testV4, testV6 bool, rounds int, targets []Target) []model.DNSResult {
	if rounds <= 0 {
		rounds = 4
	}
	if len(targets) == 0 {
		targets = DefaultTargets()
		// Append primary system resolver for quick local check
		for _, sysIP := range netx.SystemResolvers() {
			if sysIP.Is4() && testV4 {
				targets = append(targets, Target{
					ID: "system_v4", Name: "System Resolver", V4: sysIP.String(), ProbeQN: "cloudflare.com",
				})
				break
			}
		}
	}

	type job struct {
		id      string
		name    string
		family  netx.Family
		addr    netip.Addr
		dotHost string
		qname   string
	}
	var jobs []job
	for _, t := range targets {
		if testV4 && t.V4 != "" {
			if ip, err := netip.ParseAddr(t.V4); err == nil {
				jobs = append(jobs, job{t.ID, t.Name, netx.V4, ip, t.DoTHost, t.ProbeQN})
			}
		}
		if testV6 && t.V6 != "" {
			if ip, err := netip.ParseAddr(t.V6); err == nil {
				jobs = append(jobs, job{t.ID, t.Name, netx.V6, ip, t.DoTHost, t.ProbeQN})
			}
		}
	}

	results := make([]model.DNSResult, len(jobs))
	var wg sync.WaitGroup
	for i, jb := range jobs {
		wg.Add(1)
		go func(idx int, j job) {
			defer wg.Done()
			results[idx] = probeOne(ctx, stack, j.id, j.name, j.family, j.addr, j.dotHost, j.qname, rounds)
		}(i, jb)
	}
	wg.Wait()
	return results
}

func probeOne(ctx context.Context, stack *netx.Stack, id, name string, f netx.Family, ip netip.Addr, dotHost, qname string, rounds int) model.DNSResult {
	res := model.DNSResult{
		ID:      id,
		Name:    name,
		Family:  f.String(),
		Address: ip.String(),
	}
	serverUDP := net.JoinHostPort(ip.String(), "53")
	var samples []float64
	lost := 0

	for r := 0; r < rounds; r++ {
		pctx, cancel := context.WithTimeout(ctx, 1800*time.Millisecond)
		_, rtt, err := stack.DNS().QueryUDP(pctx, f, serverUDP, qname, dnsmessage.TypeA)
		cancel()
		if err != nil {
			lost++
		} else {
			samples = append(samples, float64(rtt.Microseconds())/1000.0)
		}
	}

	res.LossPct = float64(lost*100) / float64(rounds)
	if len(samples) > 0 {
		res.Reachable = true
		minV := samples[0]
		sum := 0.0
		for _, v := range samples {
			if v < minV {
				minV = v
			}
			sum += v
		}
		avg := sum / float64(len(samples))
		var variance float64
		for _, v := range samples {
			diff := v - avg
			variance += diff * diff
		}
		res.UDPMsMin = round2(minV)
		res.UDPMsAvg = round2(avg)
		res.JitterMs = round2(math.Sqrt(variance / float64(len(samples))))
	}

	if dotHost != "" {
		dctx, cancel := context.WithTimeout(ctx, 2200*time.Millisecond)
		if dotRTT, err := stack.DNS().ProbeDoT(dctx, f, ip, dotHost, 2000*time.Millisecond); err == nil {
			res.TCPDoTMs = round2(float64(dotRTT.Microseconds()) / 1000.0)
			res.Reachable = true
		}
		cancel()
	}

	return res
}

func round2(v float64) float64 {
	return math.Round(v*100) / 100
}
