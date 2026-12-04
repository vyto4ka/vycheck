package mtr

import (
	"context"
	"fmt"
	"math"
	"net"
	"net/netip"
	"strconv"
	"sync"
	"time"

	"github.com/vyto4ka/vycheck/internal/i18n"
	"github.com/vyto4ka/vycheck/internal/model"
	"github.com/vyto4ka/vycheck/internal/netx"
)

// Options tunes hop-by-hop tracing.
type Options struct {
	Minimal bool
	Rounds  int
	MaxTTL  int
	Lang    i18n.Lang
}

// Run traces the target catalog over raw ICMP (when privileged) or falls back cleanly to TCP handshake RTT.
func Run(ctx context.Context, stack *netx.Stack, f netx.Family, opts Options) *model.MTRSummaryReport {
	rounds := opts.Rounds
	if rounds <= 0 {
		if opts.Minimal {
			rounds = 3
		} else {
			rounds = 4
		}
	}
	maxTTL := opts.MaxTTL
	if maxTTL <= 0 {
		maxTTL = 24
	}

	targets := TargetsForMode(opts.Minimal, f == netx.V6)
	eng, err := openRawEngine(f, stack.SourceIP(f))
	method := "icmp"
	pathVisible := true
	hint := ""

	if err != nil {
		method = "tcp"
		pathVisible = false
		if opts.Lang == i18n.EN {
			hint = "Raw ICMP requires root / CAP_NET_RAW; measured destination RTT via TCP handshake (hop ASN path hidden)."
		} else {
			hint = "Для пошаговой карты автономок (raw ICMP) нужен запуск от root / CAP_NET_RAW. Выполнен замер задержки TCP."
		}
	} else {
		defer eng.close()
	}

	// Pace outgoing raw ICMP packets (3ms) across goroutines so routers don't rate-limit TimeExceeded replies
	pacer := time.NewTicker(3 * time.Millisecond)
	defer pacer.Stop()

	reports := make([]model.MTRTargetReport, len(targets))
	targetASNs := make([]int, len(targets))

	sem := make(chan struct{}, 6)
	var wg sync.WaitGroup
	for i, tgt := range targets {
		targetASNs[i] = tgt.ASN
		wg.Add(1)
		go func(idx int, t Target) {
			defer wg.Done()
			select {
			case sem <- struct{}{}:
				defer func() { <-sem }()
			case <-ctx.Done():
				return
			}
			reports[idx] = traceSingle(ctx, stack, f, eng, pacer.C, t, rounds, maxTTL)
		}(i, tgt)
	}
	wg.Wait()

	return FinalizeSummary(reports, targetASNs, method, pathVisible, hint)
}

func traceSingle(ctx context.Context, stack *netx.Stack, f netx.Family, eng *icmpEngine, pace <-chan time.Time, t Target, rounds, maxTTL int) model.MTRTargetReport {
	rep := model.MTRTargetReport{
		ID:     t.ID,
		Name:   t.Name,
		Group:  t.Group,
		Host:   t.Host,
		Method: "icmp",
	}
	if eng == nil {
		rep.Method = "tcp"
	}

	rctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	addrs, err := stack.DNS().LookupAddrs(rctx, t.Host, f)
	cancel()
	if err != nil || len(addrs) == 0 {
		rep.Verdict = "unreachable"
		rep.Note = "DNS lookup failed"
		return rep
	}
	dst := addrs[0]
	rep.ResolvedIP = dst.String()

	if eng == nil {
		return traceTCPFallback(ctx, stack, f, rep, dst, t.Port, rounds)
	}

	hops := make([]model.MTRHop, 0, maxTTL)
	consecutiveSilent := 0

	for ttl := 1; ttl <= maxTTL; ttl++ {
		if ctx.Err() != nil {
			break
		}
		var rtts []float64
		var hopIP netip.Addr
		reachedFinal := false
		lost := 0

	roundLoop:
		for r := 0; r < rounds; r++ {
			select {
			case <-pace:
			case <-ctx.Done():
				break roundLoop
			}
			pr, ok := eng.probe(dst, ttl, 900*time.Millisecond)
			if !ok {
				lost++
				continue
			}
			if !hopIP.IsValid() {
				hopIP = pr.from
			}
			if pr.final || pr.from == dst {
				reachedFinal = true
			}
			rtts = append(rtts, float64(pr.rtt.Microseconds())/1000.0)
		}

		hop := model.MTRHop{
			TTL:     ttl,
			LossPct: round2(float64(lost*100) / float64(rounds)),
		}
		if len(rtts) > 0 && hopIP.IsValid() {
			consecutiveSilent = 0
			hop.Responded = true
			hop.Address = hopIP.String()
			best, avg, jit := calcStats(rtts)
			hop.BestMs = best
			hop.AvgMs = avg
			hop.JitterMs = jit

			actx, acancel := context.WithTimeout(ctx, 2*time.Second)
			asn := stack.ASN().Lookup(actx, hopIP)
			acancel()
			hop.ASN = asn.Number
			hop.ASName = asn.Name
			hop.ASCountry = asn.Country
		} else {
			consecutiveSilent++
		}
		hops = append(hops, hop)

		if reachedFinal {
			break
		}
		// If 6 consecutive hops past hop 4 drop all ICMP, stop early and verify final reachability via TCP if destination never replied
		if ttl >= 8 && consecutiveSilent >= 6 {
			break
		}
	}

	// Trim trailing silent hops if destination never answered, and try TCP fallback if completely silent
	for len(hops) > 0 && !hops[len(hops)-1].Responded {
		hops = hops[:len(hops)-1]
	}
	rep.Hops = hops
	if len(hops) == 0 && t.Port > 0 {
		tcpRep := traceTCPFallback(ctx, stack, f, rep, dst, t.Port, rounds)
		if tcpRep.RTTMs > 0 {
			tcpRep.Note = fmt.Sprintf("ICMP filtered; TCP:%d reachable", t.Port)
			return tcpRep
		}
	}
	return rep
}

func traceTCPFallback(ctx context.Context, stack *netx.Stack, f netx.Family, rep model.MTRTargetReport, dst netip.Addr, port, rounds int) model.MTRTargetReport {
	rep.Method = "tcp"
	if port <= 0 {
		port = 443
	}
	addr := net.JoinHostPort(dst.String(), strconv.Itoa(port))
	var rtts []float64
	lost := 0

	for r := 0; r < rounds; r++ {
		tctx, cancel := context.WithTimeout(ctx, 1800*time.Millisecond)
		start := time.Now()
		conn, err := stack.Dialer(f, 1800*time.Millisecond).DialContext(tctx, familyTCP(f), addr)
		rtt := time.Since(start)
		cancel()
		if err != nil {
			lost++
			continue
		}
		_ = conn.Close()
		rtts = append(rtts, float64(rtt.Microseconds())/1000.0)
	}
	rep.LossPct = round2(float64(lost*100) / float64(rounds))
	if len(rtts) > 0 {
		best, _, jit := calcStats(rtts)
		rep.RTTMs = best
		rep.JitterMs = jit
		actx, acancel := context.WithTimeout(ctx, 2*time.Second)
		asn := stack.ASN().Lookup(actx, dst)
		acancel()
		if asn.Number > 0 {
			rep.ASNPath = []model.ASNStep{{ASN: asn.Number, Name: asn.Name, Country: asn.Country}}
		}
	}
	return rep
}

func familyTCP(f netx.Family) string {
	if f == netx.V6 {
		return "tcp6"
	}
	return "tcp4"
}

func calcStats(vals []float64) (best, avg, jitter float64) {
	if len(vals) == 0 {
		return 0, 0, 0
	}
	best = vals[0]
	sum := 0.0
	for _, v := range vals {
		if v < best {
			best = v
		}
		sum += v
	}
	avg = sum / float64(len(vals))
	var variance float64
	for _, v := range vals {
		d := v - avg
		variance += d * d
	}
	jitter = math.Sqrt(variance / float64(len(vals)))
	return round2(best), round2(avg), round2(jitter)
}
