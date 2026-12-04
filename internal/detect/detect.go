package detect

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.org/x/net/dns/dnsmessage"

	"github.com/vyto4ka/vycheck/internal/i18n"
	"github.com/vyto4ka/vycheck/internal/model"
	"github.com/vyto4ka/vycheck/internal/netx"
)

const notAnOpenDNSResolver = "not an opendns resolver"

// BBRHintCommand is the read-only hint shown when BBR + fq is not enabled.
const BBRHintCommand = `echo "net.core.default_qdisc=fq" >> /etc/sysctl.conf && echo "net.ipv4.tcp_congestion_control=bbr" >> /etc/sysctl.conf && sysctl -p`

// UDPBufferHintCommand is the read-only hint shown when UDP socket buffers are below 4 MiB.
const UDPBufferHintCommand = `sysctl -w net.core.rmem_max=8388608 net.core.wmem_max=8388608`

// Options configures environment and kernel checks.
type Options struct {
	Lang      i18n.Lang
	ProbePort bool // true in med/full to probe outbound TCP port 25
	Timeout   time.Duration
}

// RunFindings executes local tunnel, fake-IP, and transparent DNS interception checks concurrently.
func RunFindings(ctx context.Context, stack *netx.Stack, opts Options) []model.Finding {
	if opts.Timeout <= 0 {
		opts.Timeout = 3 * time.Second
	}
	checks := []func(context.Context, *netx.Stack, i18n.Lang) *model.Finding{
		checkTunnelDefaultRoute,
		checkResolverFakeIP,
		checkDNSInterception,
	}

	results := make([]*model.Finding, len(checks))
	var wg sync.WaitGroup
	for i, fn := range checks {
		wg.Add(1)
		go func(idx int, f func(context.Context, *netx.Stack, i18n.Lang) *model.Finding) {
			defer wg.Done()
			cctx, cancel := context.WithTimeout(ctx, opts.Timeout)
			defer cancel()
			results[idx] = f(cctx, stack, opts.Lang)
		}(i, fn)
	}
	wg.Wait()

	var out []model.Finding
	for _, f := range results {
		if f != nil {
			out = append(out, *f)
		}
	}
	return out
}

// LocalOutboundIP discovers which local IP and interface the kernel selects to reach public internet.
func LocalOutboundIP(f netx.Family) (netip.Addr, *net.Interface) {
	network, target := "udp4", "1.1.1.1:80"
	if f == netx.V6 {
		network, target = "udp6", "[2606:4700:4700::1111]:80"
	}
	conn, err := net.DialTimeout(network, target, 1500*time.Millisecond)
	if err != nil {
		return netip.Addr{}, nil
	}
	defer func() { _ = conn.Close() }()

	ua, ok := conn.LocalAddr().(*net.UDPAddr)
	if !ok {
		return netip.Addr{}, nil
	}
	addr, ok := netip.AddrFromSlice(ua.IP)
	if !ok {
		return netip.Addr{}, nil
	}
	addr = addr.Unmap()
	return addr, interfaceOwningAddr(addr)
}

func interfaceOwningAddr(target netip.Addr) *net.Interface {
	ifaces, err := net.Interfaces()
	if err != nil {
		return nil
	}
	for i := range ifaces {
		addrs, err := ifaces[i].Addrs()
		if err != nil {
			continue
		}
		for _, a := range addrs {
			if ipnet, ok := a.(*net.IPNet); ok {
				if ip, ok := netip.AddrFromSlice(ipnet.IP); ok && ip.Unmap() == target {
					return &ifaces[i]
				}
			}
		}
	}
	return nil
}

func checkTunnelDefaultRoute(_ context.Context, _ *netx.Stack, lang i18n.Lang) *model.Finding {
	src, ifc := LocalOutboundIP(netx.V4)
	if ifc == nil {
		src, ifc = LocalOutboundIP(netx.V6)
	}
	if ifc == nil {
		return nil
	}
	if !IsTunnelInterface(ifc.Name, ifc.Flags) {
		return nil
	}
	if lang == i18n.EN {
		return &model.Finding{
			ID:       "tunnel_default_route",
			Severity: model.SeverityAlert,
			Title:    "Default route goes through a local tunnel",
			Detail:   fmt.Sprintf("Traffic exits via %s (%s); traceroute hops and exit IP reflect the tunnel rather than the host NIC.", ifc.Name, src),
		}
	}
	return &model.Finding{
		ID:       "tunnel_default_route",
		Severity: model.SeverityAlert,
		Title:    "Маршрут по умолчанию идёт через локальный туннель",
		Detail:   fmt.Sprintf("Трафик уходит через %s (%s). Трассировка и внешний IP отражают туннель, а не прямой интерфейс ноды.", ifc.Name, src),
	}
}

// IsTunnelInterface reports whether an interface name or flags indicate a tunnel/VPN device.
func IsTunnelInterface(name string, flags net.Flags) bool {
	lower := strings.ToLower(strings.TrimSpace(name))
	if flags&net.FlagPointToPoint != 0 {
		return true
	}
	for _, p := range []string{"tun", "tap", "wg", "utun", "ppp", "ipsec", "nordlynx", "tailscale"} {
		if strings.HasPrefix(lower, p) {
			return true
		}
	}
	return false
}

func checkResolverFakeIP(_ context.Context, _ *netx.Stack, lang i18n.Lang) *model.Finding {
	fakeRange := netip.MustParsePrefix("198.18.0.0/15")
	for _, ip := range netx.SystemResolvers() {
		if fakeRange.Contains(ip) {
			if lang == i18n.EN {
				return &model.Finding{
					ID:       "resolver_fake_ip",
					Severity: model.SeverityAlert,
					Title:    "System DNS uses Fake-IP range (198.18.0.0/15)",
					Detail:   fmt.Sprintf("Nameserver %s synthesizes local proxy addresses (sing-box / Clash).", ip),
				}
			}
			return &model.Finding{
				ID:       "resolver_fake_ip",
				Severity: model.SeverityAlert,
				Title:    "Системный DNS использует Fake-IP (198.18.0.0/15)",
				Detail:   fmt.Sprintf("Резолвер %s синтезирует прокси-адреса (sing-box / Clash).", ip),
			}
		}
	}
	return nil
}

func checkDNSInterception(ctx context.Context, stack *netx.Stack, lang i18n.Lang) *model.Finding {
	msg, _, err := stack.DNS().QueryUDP(ctx, netx.V4, "208.67.222.222:53", "which.opendns.com", dnsmessage.TypeTXT)
	if err != nil || msg == nil {
		return nil
	}
	for _, ans := range msg.Answers {
		if txt, ok := ans.Body.(*dnsmessage.TXTResource); ok {
			val := strings.ToLower(strings.TrimSpace(strings.Join(txt.TXT, "")))
			if strings.Contains(val, notAnOpenDNSResolver) {
				if lang == i18n.EN {
					return &model.Finding{
						ID:       "dns_intercepted",
						Severity: model.SeverityWarn,
						Title:    "Outbound UDP port 53 is transparently intercepted",
						Detail:   "Query sent to OpenDNS (208.67.222.222:53) was answered by a third-party resolver; use DoH/DoT on this node.",
					}
				}
				return &model.Finding{
					ID:       "dns_intercepted",
					Severity: model.SeverityWarn,
					Title:    "Исходящий UDP порт 53 прозрачно перехватывается",
					Detail:   "Запрос к OpenDNS (208.67.222.222:53) перехвачен сторонним резолвером провайдера. Для VPN-ноды рекомендуется DoH/DoT.",
				}
			}
		}
	}
	return nil
}

// AuditKernel performs a strictly read-only inspection of Linux sysctl and interface parameters.
func AuditKernel(ctx context.Context, stack *netx.Stack, opts Options) *model.KernelAudit {
	cc := readProcTrim("/proc/sys/net/ipv4/tcp_congestion_control")
	availRaw := readProcTrim("/proc/sys/net/ipv4/tcp_available_congestion_control")
	qdisc := readProcTrim("/proc/sys/net/core/default_qdisc")
	rmem := readProcInt64("/proc/sys/net/core/rmem_max")
	wmem := readProcInt64("/proc/sys/net/core/wmem_max")
	v4fwd := readProcTrim("/proc/sys/net/ipv4/ip_forward") == "1"
	v6fwd := readProcTrim("/proc/sys/net/ipv6/conf/all/forwarding") == "1"

	var avail []string
	if availRaw != "" {
		avail = strings.Fields(availRaw)
	}
	bbrOn := strings.HasPrefix(strings.ToLower(cc), "bbr")
	fqOn := strings.HasPrefix(strings.ToLower(qdisc), "fq") // fq or fq_pie; note fq_codel is distinct
	if strings.EqualFold(qdisc, "fq_codel") {
		fqOn = false
	}

	udpOptimal := rmem >= 2500000 && wmem >= 2500000

	var primaryIface string
	var mtu int
	if _, ifc := LocalOutboundIP(netx.V4); ifc != nil {
		primaryIface = ifc.Name
		mtu = ifc.MTU
	}

	port25 := "untested"
	if opts.ProbePort && stack != nil {
		port25 = probePort25(ctx, stack)
	}

	audit := &model.KernelAudit{
		CongestionControl: cc,
		AvailableCC:       avail,
		DefaultQdisc:      qdisc,
		BBREnabled:        bbrOn,
		FQEnabled:         fqOn,
		RmemMax:           rmem,
		WmemMax:           wmem,
		UDPBufOptimal:     udpOptimal,
		IPv4Forwarding:    v4fwd,
		IPv6Forwarding:    v6fwd,
		PrimaryIface:      primaryIface,
		MTU:               mtu,
		Port25Outbound:    port25,
	}
	if !bbrOn || !fqOn {
		audit.BBRCommandHint = BBRHintCommand
	}
	if rmem > 0 && !udpOptimal {
		audit.UDPBufCommandHint = UDPBufferHintCommand
	}
	return audit
}

func probePort25(ctx context.Context, stack *netx.Stack) string {
	targets := []string{"smtp.mailgun.org:25", "gmail-smtp-in.l.google.com:25"}
	for _, tgt := range targets {
		cctx, cancel := context.WithTimeout(ctx, 2200*time.Millisecond)
		conn, err := stack.DialTCP(cctx, netx.V4, tgt, 2200*time.Millisecond)
		cancel()
		if err == nil {
			_ = conn.SetWriteDeadline(time.Now().Add(500 * time.Millisecond))
			_, _ = conn.Write([]byte("QUIT\r\n"))
			_ = conn.Close()
			return "open"
		}
	}
	return "blocked"
}

func readProcTrim(path string) string {
	b, err := os.ReadFile(path)
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(b))
}

func readProcInt64(path string) int64 {
	s := readProcTrim(path)
	n, err := strconv.ParseInt(s, 10, 64)
	if err != nil {
		return 0
	}
	return n
}
