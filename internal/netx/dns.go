package netx

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os"
	"strings"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

// Resolver performs wire-format DNS lookups over UDP, TCP, DoT, and DoH without external tools.
type Resolver struct {
	stack      *Stack
	dohURL     string
	dohClient  *http.Client
	stdRes     *net.Resolver
	txtHook    func(ctx context.Context, name string) ([]string, error) // for unit tests
}

// NewResolver constructs a wire DNS resolver backed by DoH and direct UDP fallback.
func NewResolver(stack *Stack, dohURL string) *Resolver {
	r := &Resolver{
		stack:   stack,
		dohURL:  dohURL,
		stdRes:  &net.Resolver{PreferGo: true},
	}
	if dohURL != "" && dohURL != "off" {
		// Bootstrap DoH directly to 1.1.1.1 / 1.0.0.1 so broken local /etc/resolv.conf cannot break us.
		tr := &http.Transport{
			DialContext: func(ctx context.Context, _, addr string) (net.Conn, error) {
				_, port, err := net.SplitHostPort(addr)
				if err != nil {
					port = "443"
				}
				d := stack.Dialer(V4, 4*time.Second)
				if conn, err := d.DialContext(ctx, "tcp4", net.JoinHostPort("1.1.1.1", port)); err == nil {
					return conn, nil
				}
				d6 := stack.Dialer(V6, 4*time.Second)
				return d6.DialContext(ctx, "tcp6", net.JoinHostPort("2606:4700:4700::1111", port))
			},
			TLSHandshakeTimeout: 4 * time.Second,
			TLSClientConfig: &tls.Config{
				MinVersion: tls.VersionTLS12,
				ServerName: "cloudflare-dns.com",
			},
		}
		r.dohClient = &http.Client{
			Transport: tr,
			Timeout:   5 * time.Second,
		}
	}
	return r
}

// SetTXTHook installs a test hook for TXT lookups.
func (r *Resolver) SetTXTHook(fn func(ctx context.Context, name string) ([]string, error)) {
	r.txtHook = fn
}

func buildDNSQuery(qname string, qtype dnsmessage.Type, qclass dnsmessage.Class) ([]byte, uint16, error) {
	if !strings.HasSuffix(qname, ".") {
		qname += "."
	}
	dn, err := dnsmessage.NewName(qname)
	if err != nil {
		return nil, 0, fmt.Errorf("dns name %q: %w", qname, err)
	}
	var idBytes [2]byte
	_, _ = rand.Read(idBytes[:])
	id := binary.BigEndian.Uint16(idBytes[:])

	msg := dnsmessage.Message{
		Header: dnsmessage.Header{
			ID:               id,
			RecursionDesired: true,
		},
		Questions: []dnsmessage.Question{
			{
				Name:  dn,
				Type:  qtype,
				Class: qclass,
			},
		},
	}
	pkt, err := msg.Pack()
	if err != nil {
		return nil, 0, fmt.Errorf("pack dns query: %w", err)
	}
	return pkt, id, nil
}

// QueryUDP sends a single wire DNS query to serverAddr ("ip:port") and returns the parsed message and RTT.
func (r *Resolver) QueryUDP(ctx context.Context, f Family, serverAddr, qname string, qtype dnsmessage.Type) (*dnsmessage.Message, time.Duration, error) {
	return r.QueryUDPClass(ctx, f, serverAddr, qname, qtype, dnsmessage.ClassINET)
}

// QueryUDPClass sends a wire DNS query with a custom DNS class (e.g. ClassCHAOS for id.server).
func (r *Resolver) QueryUDPClass(ctx context.Context, f Family, serverAddr, qname string, qtype dnsmessage.Type, qclass dnsmessage.Class) (*dnsmessage.Message, time.Duration, error) {
	pkt, id, err := buildDNSQuery(qname, qtype, qclass)
	if err != nil {
		return nil, 0, err
	}

	deadline, ok := ctx.Deadline()
	timeout := 2500 * time.Millisecond
	if ok {
		if rem := time.Until(deadline); rem < timeout {
			timeout = rem
		}
	}
	if timeout <= 0 {
		return nil, 0, context.DeadlineExceeded
	}

	conn, err := r.stack.DialUDP(ctx, f, serverAddr, timeout)
	if err != nil {
		return nil, 0, err
	}
	defer func() { _ = conn.Close() }()

	_ = conn.SetDeadline(time.Now().Add(timeout))
	start := time.Now()
	if _, err := conn.Write(pkt); err != nil {
		return nil, 0, err
	}

	buf := make([]byte, 2048)
	n, err := conn.Read(buf)
	rtt := time.Since(start)
	if err != nil {
		return nil, 0, err
	}

	var resp dnsmessage.Message
	if err := resp.Unpack(buf[:n]); err != nil {
		return nil, rtt, fmt.Errorf("unpack dns reply: %w", err)
	}
	if resp.ID != id {
		return nil, rtt, errors.New("dns transaction ID mismatch")
	}
	return &resp, rtt, nil
}

// ProbeDoT measures TCP + TLS 1.2+ handshake latency to a DNS-over-TLS server (port 853).
func (r *Resolver) ProbeDoT(ctx context.Context, f Family, ip netip.Addr, serverName string, timeout time.Duration) (time.Duration, error) {
	if timeout <= 0 {
		timeout = 2500 * time.Millisecond
	}
	addr := net.JoinHostPort(ip.String(), "853")
	start := time.Now()
	rawConn, err := r.stack.Dialer(f, timeout).DialContext(ctx, f.tcpNetwork(), addr)
	if err != nil {
		return 0, err
	}
	defer func() { _ = rawConn.Close() }()

	_ = rawConn.SetDeadline(time.Now().Add(timeout))
	cfg := &tls.Config{
		MinVersion: tls.VersionTLS12,
		ServerName: serverName,
	}
	if serverName == "" {
		// System resolvers often have no known TLS hostname; fall back to plain TCP/53 connect RTT.
		return time.Since(start), nil
	}
	tlsConn := tls.Client(rawConn, cfg)
	if err := tlsConn.HandshakeContext(ctx); err != nil {
		return 0, err
	}
	return time.Since(start), nil
}

// QueryDoH performs an RFC 8484 DNS-over-HTTPS wire query.
func (r *Resolver) QueryDoH(ctx context.Context, qname string, qtype dnsmessage.Type) (*dnsmessage.Message, error) {
	if r.dohClient == nil {
		return nil, errors.New("DoH disabled")
	}
	pkt, _, err := buildDNSQuery(qname, qtype, dnsmessage.ClassINET)
	if err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, r.dohURL, bytes.NewReader(pkt))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/dns-message")
	req.Header.Set("Accept", "application/dns-message")

	resp, err := r.dohClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("doh HTTP %d", resp.StatusCode)
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 65535))
	if err != nil {
		return nil, err
	}
	var msg dnsmessage.Message
	if err := msg.Unpack(raw); err != nil {
		return nil, err
	}
	return &msg, nil
}

func (r *Resolver) queryAny(ctx context.Context, qname string, qtype dnsmessage.Type) (*dnsmessage.Message, error) {
	if msg, err := r.QueryDoH(ctx, qname, qtype); err == nil {
		return msg, nil
	}
	for _, srv := range []string{"1.1.1.1:53", "8.8.8.8:53", "9.9.9.9:53"} {
		if msg, _, err := r.QueryUDP(ctx, V4, srv, qname, qtype); err == nil {
			return msg, nil
		}
	}
	return nil, fmt.Errorf("dns resolution failed for %s", qname)
}

// LookupAddrs resolves A or AAAA records for host.
func (r *Resolver) LookupAddrs(ctx context.Context, host string, f Family) ([]netip.Addr, error) {
	if ip, err := netip.ParseAddr(host); err == nil {
		ip = ip.Unmap()
		if (f == V4 && ip.Is4()) || (f == V6 && ip.Is6()) {
			return []netip.Addr{ip}, nil
		}
		return nil, fmt.Errorf("address %s does not match family %s", ip, f)
	}

	qtype := dnsmessage.TypeA
	if f == V6 {
		qtype = dnsmessage.TypeAAAA
	}
	if msg, err := r.queryAny(ctx, host, qtype); err == nil {
		var out []netip.Addr
		for _, ans := range msg.Answers {
			switch body := ans.Body.(type) {
			case *dnsmessage.AResource:
				if f == V4 {
					out = append(out, netip.AddrFrom4(body.A))
				}
			case *dnsmessage.AAAAResource:
				if f == V6 {
					out = append(out, netip.AddrFrom16(body.AAAA))
				}
			}
		}
		if len(out) > 0 {
			return out, nil
		}
	}

	// Fallback to stdlib resolver
	addrs, err := r.stdRes.LookupNetIP(ctx, ipNetworkName(f), host)
	if err != nil {
		return nil, err
	}
	out := make([]netip.Addr, 0, len(addrs))
	for _, a := range addrs {
		a = a.Unmap()
		if (f == V4 && a.Is4()) || (f == V6 && a.Is6()) {
			out = append(out, a)
		}
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("no %s records for %s", f, host)
	}
	return out, nil
}

func ipNetworkName(f Family) string {
	if f == V6 {
		return "ip6"
	}
	return "ip4"
}

// LookupTXT resolves TXT records for name.
func (r *Resolver) LookupTXT(ctx context.Context, name string) ([]string, error) {
	if r.txtHook != nil {
		return r.txtHook(ctx, name)
	}
	msg, err := r.queryAny(ctx, name, dnsmessage.TypeTXT)
	if err != nil {
		return r.stdRes.LookupTXT(ctx, name)
	}
	var out []string
	for _, ans := range msg.Answers {
		if txt, ok := ans.Body.(*dnsmessage.TXTResource); ok {
			out = append(out, strings.Join(txt.TXT, ""))
		}
	}
	return out, nil
}

// LookupA resolves raw IPv4 A answers (used by native DNSBL lookups).
func (r *Resolver) LookupA(ctx context.Context, name string) ([]netip.Addr, error) {
	// Prefer direct UDP to public recursors that do NOT block DNSBL (Quad9 / OpenDNS / system) before DoH
	for _, srv := range append(SystemResolversV4(), "9.9.9.9:53", "208.67.222.222:53", "1.1.1.1:53") {
		msg, _, err := r.QueryUDP(ctx, V4, srv, name, dnsmessage.TypeA)
		if err != nil {
			continue
		}
		if msg.RCode == dnsmessage.RCodeNameError {
			return nil, nil // NXDOMAIN = Clean
		}
		var out []netip.Addr
		for _, ans := range msg.Answers {
			if a, ok := ans.Body.(*dnsmessage.AResource); ok {
				out = append(out, netip.AddrFrom4(a.A))
			}
		}
		return out, nil
	}
	return nil, errors.New("all dnsbl resolvers timed out")
}

// LookupPTR resolves reverse DNS (in-addr.arpa / ip6.arpa) for ip.
func (r *Resolver) LookupPTR(ctx context.Context, ip netip.Addr) string {
	arpa := reverseArpa(ip)
	if arpa == "" {
		return ""
	}
	msg, err := r.queryAny(ctx, arpa, dnsmessage.TypePTR)
	if err != nil {
		return ""
	}
	for _, ans := range msg.Answers {
		if ptr, ok := ans.Body.(*dnsmessage.PTRResource); ok {
			return strings.TrimSuffix(ptr.PTR.String(), ".")
		}
	}
	return ""
}

func reverseArpa(ip netip.Addr) string {
	ip = ip.Unmap()
	if !ip.IsValid() {
		return ""
	}
	if ip.Is4() {
		b := ip.As4()
		return fmt.Sprintf("%d.%d.%d.%d.in-addr.arpa", b[3], b[2], b[1], b[0])
	}
	b := ip.As16()
	var sb strings.Builder
	const hex = "0123456789abcdef"
	for i := 15; i >= 0; i-- {
		sb.WriteByte(hex[b[i]&0x0f])
		sb.WriteByte('.')
		sb.WriteByte(hex[b[i]>>4])
		sb.WriteByte('.')
	}
	sb.WriteString("ip6.arpa")
	return sb.String()
}

// SystemResolvers returns all valid nameserver IP addresses configured in /etc/resolv.conf.
func SystemResolvers() []netip.Addr {
	data, err := os.ReadFile("/etc/resolv.conf")
	if err != nil {
		return nil
	}
	return ParseResolvConf(string(data))
}

// ParseResolvConf extracts nameserver addresses from resolv.conf content.
func ParseResolvConf(content string) []netip.Addr {
	var out []netip.Addr
	for _, line := range strings.Split(content, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, ";") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) >= 2 && fields[0] == "nameserver" {
			raw := fields[1]
			if idx := strings.IndexByte(raw, '%'); idx > 0 {
				raw = raw[:idx]
			}
			if ip, err := netip.ParseAddr(raw); err == nil {
				out = append(out, ip.Unmap())
			}
		}
	}
	return out
}

// SystemResolversV4 returns non-loopback IPv4 system resolvers formatted as "ip:53".
func SystemResolversV4() []string {
	var out []string
	for _, ip := range SystemResolvers() {
		if ip.Is4() && !ip.IsLoopback() {
			out = append(out, net.JoinHostPort(ip.String(), "53"))
		}
	}
	return out
}
