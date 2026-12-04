package mtr

import (
	"fmt"
	"math"
	"sort"

	"github.com/vyto4ka/vycheck/internal/model"
)

const (
	excessOnNetMs  = 5.0
	excessRegionMs = 28.0
	excessContMs   = 75.0
	detourJumpMs   = 55.0
)

// AnalyzeTarget evaluates hop latencies, ASN path, transit providers, relative-to-floor verdict, and 0..100 score.
func AnalyzeTarget(t *model.MTRTargetReport, targetASN int, floorMs float64) {
	if t == nil {
		return
	}
	if t.Method == "tcp" {
		if t.RTTMs <= 0 {
			t.Verdict = "unreachable"
			t.Score = 0
			return
		}
		if floorMs > 0 && t.RTTMs > floorMs {
			t.ExcessMs = round2(t.RTTMs - floorMs)
		}
		switch {
		case t.ExcessMs <= excessOnNetMs || t.RTTMs <= 15:
			t.Verdict = "direct"
			t.Score = 95
		case t.ExcessMs <= excessRegionMs || t.RTTMs <= 50:
			t.Verdict = "peered"
			t.Score = 82
		case t.ExcessMs <= excessContMs || t.RTTMs <= 110:
			t.Verdict = "peered"
			t.Score = 68
		default:
			t.Verdict = "detour"
			t.Score = 40
		}
		return
	}

	var lastResp *model.MTRHop
	var asnPath []model.ASNStep
	var transits []string
	seenTransit := map[string]bool{}
	enteredDest := false
	maxJump := 0.0
	prevBest := 0.0
	respHops := 0

	for i := range t.Hops {
		h := &t.Hops[i]
		if !h.Responded {
			continue
		}
		respHops++
		lastResp = h
		if prevBest > 0 && h.BestMs > prevBest {
			if jmp := h.BestMs - prevBest; jmp > maxJump {
				maxJump = jmp
			}
		}
		if h.BestMs > 0 {
			prevBest = h.BestMs
		}

		if h.ASN > 0 {
			if targetASN > 0 && h.ASN == targetASN {
				enteredDest = true
			}
			tName, isTr := TransitASNs[h.ASN]
			if isTr && !enteredDest && (targetASN == 0 || h.ASN != targetASN) {
				if !seenTransit[tName] {
					seenTransit[tName] = true
					transits = append(transits, tName)
				}
			}
			if len(asnPath) == 0 || asnPath[len(asnPath)-1].ASN != h.ASN {
				stepName := h.ASName
				if stepName == "" && isTr {
					stepName = tName
				}
				asnPath = append(asnPath, model.ASNStep{
					ASN:       h.ASN,
					Name:      stepName,
					Country:   h.ASCountry,
					IsTransit: isTr && !enteredDest,
				})
			}
		}
	}

	t.HopCount = respHops
	t.ASNPath = asnPath
	t.Transits = transits

	if lastResp == nil {
		t.Verdict = "unreachable"
		t.LossPct = 100
		t.Score = 0
		return
	}

	t.RTTMs = lastResp.BestMs
	t.JitterMs = lastResp.JitterMs
	t.LossPct = lastResp.LossPct
	if floorMs > 0 && t.RTTMs > floorMs {
		t.ExcessMs = round2(t.RTTMs - floorMs)
	}

	// Sub-0.3ms with only 1 hop to a public remote IP indicates local interception
	if respHops == 1 && t.RTTMs < 0.35 && lastResp.Address == t.ResolvedIP {
		t.Verdict = "intercepted"
		t.Score = 0
		t.Note = "answered locally (<0.35 ms, 1 hop)"
		return
	}

	switch {
	case maxJump > detourJumpMs && t.ExcessMs > excessContMs:
		t.Verdict = "detour"
		t.Note = fmt.Sprintf("+%.0f ms single-hop jump", maxJump)
	case len(transits) > 0:
		t.Verdict = "transit"
	case t.ExcessMs <= excessOnNetMs:
		t.Verdict = "direct"
	case t.ExcessMs <= excessContMs:
		t.Verdict = "peered"
	default:
		t.Verdict = "detour"
	}

	sc := 100
	switch {
	case t.ExcessMs <= excessOnNetMs:
	case t.ExcessMs <= excessRegionMs:
		sc -= 10
	case t.ExcessMs <= excessContMs:
		sc -= 26
	default:
		sc -= 50
	}
	sc -= 10 * len(transits)
	if maxJump > detourJumpMs {
		sc -= 12
	}
	if t.LossPct > 0 && t.LossPct < 100 {
		sc -= int(t.LossPct * 0.3)
	}
	if sc < 0 {
		sc = 0
	}
	t.Score = sc
}

// FinalizeSummary computes the floor latency across all targets, runs AnalyzeTarget on each, and builds MTRSummaryReport.
func FinalizeSummary(targets []model.MTRTargetReport, targetASNs []int, method string, pathVisible bool, hint string) *model.MTRSummaryReport {
	floor := 0.0
	for i := range targets {
		cand := targets[i].RTTMs
		if targets[i].Method == "icmp" {
			for j := len(targets[i].Hops) - 1; j >= 0; j-- {
				if targets[i].Hops[j].Responded && targets[i].Hops[j].BestMs > 0 {
					cand = targets[i].Hops[j].BestMs
					break
				}
			}
		}
		if cand > 0.35 && (floor == 0 || cand < floor) {
			floor = cand
		}
	}

	sum := &model.MTRSummaryReport{
		Method:         method,
		PathVisible:    pathVisible,
		CapabilityHint: hint,
		FloorMs:        round2(floor),
		Targets:        targets,
	}

	var rtts []float64
	scoreSum := 0
	scored := 0

	for i := range sum.Targets {
		asn := 0
		if i < len(targetASNs) {
			asn = targetASNs[i]
		}
		AnalyzeTarget(&sum.Targets[i], asn, floor)
		switch sum.Targets[i].Verdict {
		case "direct":
			sum.DirectCount++
		case "peered":
			sum.PeeredCount++
		case "transit":
			sum.TransitCount++
		case "detour":
			sum.DetourCount++
		default:
			sum.Unreachable++
		}
		if sum.Targets[i].Verdict != "unreachable" {
			scoreSum += sum.Targets[i].Score
			scored++
			if sum.Targets[i].RTTMs > 0 {
				rtts = append(rtts, sum.Targets[i].RTTMs)
			}
		}
	}
	if scored > 0 {
		sum.Score = scoreSum / scored
	}
	if len(rtts) > 0 {
		sort.Float64s(rtts)
		sum.MedianRTTMs = round2(rtts[len(rtts)/2])
	}
	return sum
}

func round2(v float64) float64 {
	return math.Round(v*100) / 100
}
