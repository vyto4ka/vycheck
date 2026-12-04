package mtr

import (
	"testing"

	"github.com/vyto4ka/vycheck/internal/model"
)

func TestFinalizeSummaryVerdictsAndASNChain(t *testing.T) {
	targets := []model.MTRTargetReport{
		{
			ID: "cloudflare", Name: "Cloudflare", Method: "icmp", ResolvedIP: "1.1.1.1",
			Hops: []model.MTRHop{
				{TTL: 1, Responded: true, Address: "198.51.100.1", ASN: 24940, ASName: "HETZNER", BestMs: 0.6},
				{TTL: 2, Responded: true, Address: "1.1.1.1", ASN: 13335, ASName: "CLOUDFLARE", BestMs: 1.4},
			},
		},
		{
			ID: "ru_rt", Name: "Rostelecom", Method: "icmp", ResolvedIP: "213.59.0.1",
			Hops: []model.MTRHop{
				{TTL: 1, Responded: true, Address: "198.51.100.1", ASN: 24940, ASName: "HETZNER", BestMs: 0.6},
				{TTL: 2, Responded: true, Address: "198.51.100.2", ASN: 24940, ASName: "HETZNER", BestMs: 0.9},
				{TTL: 3, Responded: true, Address: "87.245.200.1", ASN: 9002, ASName: "RETN", BestMs: 18.0},
				{TTL: 4, Responded: true, Address: "213.59.0.1", ASN: 12389, ASName: "ROSTELECOM", BestMs: 34.0},
			},
		},
		{
			ID: "detour_node", Name: "Detour Target", Method: "icmp", ResolvedIP: "192.0.2.99",
			Hops: []model.MTRHop{
				{TTL: 1, Responded: true, Address: "198.51.100.1", ASN: 24940, BestMs: 0.7},
				{TTL: 2, Responded: true, Address: "192.0.2.99", ASN: 64500, BestMs: 120.0},
			},
		},
	}

	sum := FinalizeSummary(targets, []int{13335, 12389, 64500}, "icmp", true, "")
	if sum.FloorMs != 1.4 {
		t.Fatalf("expected floor 1.4ms, got %.2f", sum.FloorMs)
	}
	if sum.Targets[0].Verdict != "direct" {
		t.Fatalf("expected cloudflare direct, got %s", sum.Targets[0].Verdict)
	}
	if sum.Targets[1].Verdict != "transit" || len(sum.Targets[1].Transits) != 1 || sum.Targets[1].Transits[0] != "RETN" {
		t.Fatalf("expected RETN transit on Rostelecom route, got verdict=%s transits=%v", sum.Targets[1].Verdict, sum.Targets[1].Transits)
	}
	// Consecutive AS24940 hops must collapse into 1 entry in ASNPath -> total 3 ASNs (24940 -> 9002 -> 12389)
	if len(sum.Targets[1].ASNPath) != 3 {
		t.Fatalf("expected collapsed ASN path of length 3, got %+v", sum.Targets[1].ASNPath)
	}
	if sum.Targets[2].Verdict != "detour" {
		t.Fatalf("expected detour verdict on +119ms jump, got %s", sum.Targets[2].Verdict)
	}
}
