package netx

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"syscall"
	"time"
)

// Family selects IPv4 or IPv6 sockets.
type Family uint8

const (
	V4 Family = 4
	V6 Family = 6
)

func (f Family) String() string {
	if f == V6 {
		return "ipv6"
	}
	return "ipv4"
}

func (f Family) tcpNetwork() string {
	if f == V6 {
		return "tcp6"
	}
	return "tcp4"
}

func (f Family) udpNetwork() string {
	if f == V6 {
		return "udp6"
	}
	return "udp4"
}

// DefaultBrowserUA mimics a standard modern desktop browser for service geo checks.
const DefaultBrowserUA = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/134.0.0.0 Safari/537.36"

// Options configures the network stack.
type Options struct {
	Interface string
	Timeout   time.Duration
	DoHURL    string // empty means default Cloudflare DoH; "off" disables DoH
}

// Stack manages family-pinned HTTP, TCP, UDP, and DNS transports.
type Stack struct {
	iface   string
	srcV4   netip.Addr
	srcV6   netip.Addr
	timeout time.Duration
	httpV4  *http.Client
	httpV6  *http.Client
	dns     *Resolver
	asn     *ASNResolver
}

// New creates a configured network stack, resolving -i <iface|ip> if specified.
func New(opts Options) (*Stack, error) {
	if opts.Timeout <= 0 {
		opts.Timeout = 7 * time.Second
	}
	s := &Stack{
		timeout: opts.Timeout,
	}
	if spec := strings.TrimSpace(opts.Interface); spec != "" {
		if ip, err := netip.ParseAddr(spec); err == nil {
			ip = ip.Unmap()
			if ip.Is4() {
				s.srcV4 = ip
			} else {
				s.srcV6 = ip
			}
		} else {
			ifc, err := net.InterfaceByName(spec)
			if err != nil {
				return nil, fmt.Errorf("bind interface %q: %w", spec, err)
			}
			s.iface = ifc.Name
			s.srcV4, s.srcV6 = interfaceGlobalAddrs(ifc)
		}
	}

	s.httpV4 = s.buildHTTPClient(V4)
	s.httpV6 = s.buildHTTPClient(V6)
	doh := opts.DoHURL
	if doh == "" {
		doh = "https://1.1.1.1/dns-query"
	}
	s.dns = NewResolver(s, doh)
	s.asn = NewASNResolver(s.dns)
	return s, nil
}

func interfaceGlobalAddrs(ifc *net.Interface) (v4, v6 netip.Addr) {
	addrs, err := ifc.Addrs()
	if err != nil {
		return v4, v6
	}
	for _, a := range addrs {
		var stdIP net.IP
		switch v := a.(type) {
		case *net.IPNet:
			stdIP = v.IP
		case *net.IPAddr:
			stdIP = v.IP
		}
		ip, ok := netip.AddrFromSlice(stdIP)
		if !ok {
			continue
		}
		ip = ip.Unmap()
		if !ip.IsGlobalUnicast() {
			continue
		}
		if ip.Is4() && !v4.IsValid() {
			v4 = ip
		} else if ip.Is6() && !ip.IsPrivate() && !v6.IsValid() {
			v6 = ip
		}
	}
	return v4, v6
}

// Interface returns the bound interface name, if any.
func (s *Stack) Interface() string { return s.iface }

// SourceIP returns the bound local source IP for family, if any.
func (s *Stack) SourceIP(f Family) netip.Addr {
	if f == V6 {
		return s.srcV6
	}
	return s.srcV4
}

// Timeout returns the per-request timeout.
func (s *Stack) Timeout() time.Duration { return s.timeout }

// DNS returns the DNS resolver.
func (s *Stack) DNS() *Resolver { return s.dns }

// ASN returns the BGP/Team Cymru ASN resolver.
func (s *Stack) ASN() *ASNResolver { return s.asn }

// Dialer builds a net.Dialer pinned to the requested address family and source IP/interface.
func (s *Stack) Dialer(f Family, timeout time.Duration) *net.Dialer {
	if timeout <= 0 {
		timeout = s.timeout
	}
	d := &net.Dialer{
		Timeout:   timeout,
		KeepAlive: 15 * time.Second,
	}
	src := s.SourceIP(f)
	if src.IsValid() {
		d.LocalAddr = &net.TCPAddr{IP: src.AsSlice()}
	}
	if s.iface != "" {
		iface := s.iface
		d.Control = func(network, address string, c syscall.RawConn) error {
			return bindRawConnToDevice(c, iface)
		}
	}
	return d
}

// DialTCP opens a family-pinned TCP connection, resolving hostnames via our resolver first when needed.
func (s *Stack) DialTCP(ctx context.Context, f Family, addr string, timeout time.Duration) (net.Conn, error) {
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, fmt.Errorf("invalid address %q: %w", addr, err)
	}
	targetIP, parseErr := netip.ParseAddr(host)
	if parseErr != nil && s.dns != nil {
		ips, lerr := s.dns.LookupAddrs(ctx, host, f)
		if lerr == nil && len(ips) > 0 {
			targetIP = ips[0]
		}
	}
	dialAddr := addr
	if targetIP.IsValid() {
		dialAddr = net.JoinHostPort(targetIP.String(), port)
	}
	d := s.Dialer(f, timeout)
	return d.DialContext(ctx, f.tcpNetwork(), dialAddr)
}

// DialUDP opens a family-pinned UDP socket connected to addr.
func (s *Stack) DialUDP(ctx context.Context, f Family, addr string, timeout time.Duration) (net.Conn, error) {
	if timeout <= 0 {
		timeout = s.timeout
	}
	d := &net.Dialer{Timeout: timeout}
	if src := s.SourceIP(f); src.IsValid() {
		d.LocalAddr = &net.UDPAddr{IP: src.AsSlice()}
	}
	if s.iface != "" {
		iface := s.iface
		d.Control = func(network, address string, c syscall.RawConn) error {
			return bindRawConnToDevice(c, iface)
		}
	}
	return d.DialContext(ctx, f.udpNetwork(), addr)
}

func (s *Stack) buildHTTPClient(f Family) *http.Client {
	tr := &http.Transport{
		Proxy: nil, // Measure direct node connectivity unless testing local env
		DialContext: func(ctx context.Context, _, addr string) (net.Conn, error) {
			return s.DialTCP(ctx, f, addr, s.timeout)
		},
		TLSHandshakeTimeout:   s.timeout,
		ResponseHeaderTimeout: s.timeout,
		IdleConnTimeout:       20 * time.Second,
		MaxIdleConnsPerHost:   4,
		TLSClientConfig: &tls.Config{
			MinVersion: tls.VersionTLS12,
		},
	}
	return &http.Client{
		Transport: tr,
		Timeout:   s.timeout + 3*time.Second,
	}
}

// Request describes a bounded HTTP probe.
type Request struct {
	Method        string
	URL           string
	Headers       map[string]string
	Form          url.Values
	RawBody       []byte
	UserAgent     string
	NoRedirect    bool
	MaxBytes      int64
	CustomTimeout time.Duration
}

// Response holds the bounded HTTP reply.
type Response struct {
	Status   int
	FinalURL string
	Headers  http.Header
	Body     []byte
}

// Text returns Body as string.
func (r *Response) Text() string {
	if r == nil {
		return ""
	}
	return string(r.Body)
}

// Do executes a family-pinned HTTP request with bounded body reading and gzip support.
func (s *Stack) Do(ctx context.Context, f Family, req Request) (*Response, error) {
	timeout := s.timeout
	if req.CustomTimeout > 0 {
		timeout = req.CustomTimeout
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	method := req.Method
	if method == "" {
		if len(req.Form) > 0 || len(req.RawBody) > 0 {
			method = http.MethodPost
		} else {
			method = http.MethodGet
		}
	}

	var bodyReader io.Reader
	contentType := ""
	if len(req.RawBody) > 0 {
		bodyReader = bytes.NewReader(req.RawBody)
	} else if len(req.Form) > 0 {
		bodyReader = strings.NewReader(req.Form.Encode())
		contentType = "application/x-www-form-urlencoded"
	}

	httpReq, err := http.NewRequestWithContext(ctx, method, req.URL, bodyReader)
	if err != nil {
		return nil, fmt.Errorf("create request: %w", err)
	}

	ua := req.UserAgent
	if ua == "" {
		ua = DefaultBrowserUA
	}
	httpReq.Header.Set("User-Agent", ua)
	httpReq.Header.Set("Accept-Encoding", "gzip")
	if contentType != "" {
		httpReq.Header.Set("Content-Type", contentType)
	}
	for k, v := range req.Headers {
		httpReq.Header.Set(k, v)
	}

	baseClient := s.httpV4
	if f == V6 {
		baseClient = s.httpV6
	}
	client := baseClient
	if req.NoRedirect {
		cloned := *baseClient
		cloned.CheckRedirect = func(_ *http.Request, _ []*http.Request) error {
			return http.ErrUseLastResponse
		}
		client = &cloned
	}

	resp, err := client.Do(httpReq)
	if err != nil {
		return nil, err
	}
	defer func() { _ = resp.Body.Close() }()

	maxBytes := req.MaxBytes
	if maxBytes <= 0 {
		maxBytes = 2 << 20 // 2 MiB cap
	}
	var reader io.Reader = resp.Body
	if strings.EqualFold(resp.Header.Get("Content-Encoding"), "gzip") {
		gz, gerr := gzip.NewReader(resp.Body)
		if gerr == nil {
			defer func() { _ = gz.Close() }()
			reader = gz
		}
	}
	data, rerr := io.ReadAll(io.LimitReader(reader, maxBytes))
	if rerr != nil && !errors.Is(rerr, io.EOF) && !errors.Is(rerr, io.ErrUnexpectedEOF) {
		return nil, fmt.Errorf("read response: %w", rerr)
	}

	finalURL := req.URL
	if resp.Request != nil && resp.Request.URL != nil {
		finalURL = resp.Request.URL.String()
	}

	return &Response{
		Status:   resp.StatusCode,
		FinalURL: finalURL,
		Headers:  resp.Header,
		Body:     data,
	}, nil
}

// MaskIP masks the last octet of an IPv4 address (a.b.c.*) or the interface ID of IPv6 (/64::*) for screenshots.
func MaskIP(raw string) string {
	ip, err := netip.ParseAddr(strings.TrimSpace(raw))
	if err != nil {
		return raw
	}
	ip = ip.Unmap()
	if ip.Is4() {
		b := ip.As4()
		return fmt.Sprintf("%d.%d.%d.*", b[0], b[1], b[2])
	}
	p64 := netip.PrefixFrom(ip, 64).Masked().Addr().String()
	return strings.TrimSuffix(p64, "::") + "::*"
}

// MaskPTR masks the host octet inside reverse-DNS PTR records that embed the server's IPv4 address
// in forward or reversed dotted/dashed notation (e.g. static.45.113.0.203.clients.your-server.de).
func MaskPTR(ptr, rawIP string) string {
	if ptr == "" || rawIP == "" {
		return ptr
	}
	ip, err := netip.ParseAddr(strings.TrimSpace(rawIP))
	if err != nil {
		return ptr
	}
	ip = ip.Unmap()
	if !ip.Is4() {
		return strings.ReplaceAll(ptr, ip.String(), MaskIP(rawIP))
	}
	b := ip.As4()
	replacements := [][2]string{
		{fmt.Sprintf("%d.%d.%d.%d", b[0], b[1], b[2], b[3]), fmt.Sprintf("%d.%d.%d.*", b[0], b[1], b[2])},
		{fmt.Sprintf("%d-%d-%d-%d", b[0], b[1], b[2], b[3]), fmt.Sprintf("%d-%d-%d-*", b[0], b[1], b[2])},
		{fmt.Sprintf("%d.%d.%d.%d", b[3], b[2], b[1], b[0]), fmt.Sprintf("*.%d.%d.%d", b[2], b[1], b[0])},
		{fmt.Sprintf("%d-%d-%d-%d", b[3], b[2], b[1], b[0]), fmt.Sprintf("*-%d-%d-%d", b[2], b[1], b[0])},
	}
	out := ptr
	for _, r := range replacements {
		out = strings.ReplaceAll(out, r[0], r[1])
	}
	return out
}

