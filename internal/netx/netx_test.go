package netx

import (
	"context"
	"net"
	"net/netip"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

func TestMaskIPAndCymru(t *testing.T) {
	if got := MaskIP("203.0.113.45"); got != "203.0.113.*" {
		t.Fatalf("MaskIP v4 = %q, want 203.0.113.*", got)
	}
	if got := MaskIP("2a01:4f8:c010:1234::1"); got != "2a01:4f8:c010:1234::*" {
		t.Fatalf("MaskIP v6 = %q, want 2a01:4f8:c010:1234::*", got)
	}
	if got := MaskPTR("static.45.113.0.203.clients.your-server.de", "203.0.113.45"); got != "static.*.113.0.203.clients.your-server.de" {
		t.Fatalf("MaskPTR reversed dotted = %q", got)
	}
	if got := MaskPTR("vds-203-0-113-45.example.net", "203.0.113.45"); got != "vds-203-0-113-*.example.net" {
		t.Fatalf("MaskPTR forward dashed = %q", got)
	}
	if q := CymruOriginQuery(netip.MustParseAddr("8.8.8.8")); q != "8.8.8.8.origin.asn.cymru.com" {
		t.Fatalf("unexpected v4 cymru: %s", q)
	}
	if IsPublicRoutable(netip.MustParseAddr("100.64.1.1")) {
		t.Fatal("CGNAT 100.64.1.1 must not be considered BGP routable")
	}
}

func TestASNResolverLookupCached(t *testing.T) {
	stack, err := New(Options{Timeout: 2 * time.Second, DoHURL: "off"})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	calls := 0
	stack.DNS().SetTXTHook(func(_ context.Context, name string) ([]string, error) {
		calls++
		switch name {
		case "10.100.51.198.origin.asn.cymru.com":
			return []string{"24940 | 198.51.100.0/24 | DE | ripencc | 2006-05-19"}, nil
		case "AS24940.asn.cymru.com":
			return []string{"24940 | DE | ripencc | 2002-06-03 | HETZNER-AS, DE"}, nil
		default:
			return nil, nil
		}
	})

	ip := netip.MustParseAddr("198.51.100.10")
	a1 := stack.ASN().Lookup(context.Background(), ip)
	a2 := stack.ASN().Lookup(context.Background(), ip)
	if a1.Number != 24940 || a1.Name != "HETZNER-AS" || a1.Country != "DE" {
		t.Fatalf("unexpected ASN info: %+v", a1)
	}
	if a2 != a1 || calls != 2 {
		t.Fatalf("expected cached second lookup (2 TXT queries total), got %d", calls)
	}
}

func TestQueryUDPLocalDNSServer(t *testing.T) {
	pc, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("ListenPacket: %v", err)
	}
	defer func() { _ = pc.Close() }()

	go func() {
		buf := make([]byte, 512)
		n, addr, rerr := pc.ReadFrom(buf)
		if rerr != nil {
			return
		}
		var req dnsmessage.Message
		if req.Unpack(buf[:n]) != nil || len(req.Questions) == 0 {
			return
		}
		resp := dnsmessage.Message{
			Header: dnsmessage.Header{
				ID:       req.ID,
				Response: true,
			},
			Questions: req.Questions,
			Answers: []dnsmessage.Resource{
				{
					Header: dnsmessage.ResourceHeader{
						Name:  req.Questions[0].Name,
						Type:  dnsmessage.TypeA,
						Class: dnsmessage.ClassINET,
						TTL:   60,
					},
					Body: &dnsmessage.AResource{A: [4]byte{93, 184, 216, 34}},
				},
			},
		}
		if pkt, perr := resp.Pack(); perr == nil {
			_, _ = pc.WriteTo(pkt, addr)
		}
	}()

	stack, err := New(Options{Timeout: 2 * time.Second, DoHURL: "off"})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	msg, rtt, err := stack.DNS().QueryUDP(context.Background(), V4, pc.LocalAddr().String(), "example.com", dnsmessage.TypeA)
	if err != nil {
		t.Fatalf("QueryUDP: %v", err)
	}
	if len(msg.Answers) != 1 || rtt <= 0 {
		t.Fatalf("unexpected reply answers=%d rtt=%v", len(msg.Answers), rtt)
	}
}
