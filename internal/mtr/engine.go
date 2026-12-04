package mtr

import (
	"bytes"
	"encoding/binary"
	"net"
	"net/netip"
	"os"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/net/icmp"
	"golang.org/x/net/ipv4"
	"golang.org/x/net/ipv6"

	"github.com/vyto4ka/vycheck/internal/netx"
)

var probeMagic = [4]byte{'v', 'y', 'c', 'k'}

type probeReply struct {
	from  netip.Addr
	rtt   time.Duration
	final bool
}

type inflightProbe struct {
	sentAt time.Time
	dst    netip.Addr
	ch     chan probeReply
}

// icmpEngine multiplexes concurrent hop probes over a single raw ICMPv4 or ICMPv6 socket.
type icmpEngine struct {
	family netx.Family
	conn   *icmp.PacketConn
	v4     *ipv4.PacketConn
	v6     *ipv6.PacketConn
	id     uint16

	sendMu sync.Mutex
	mu     sync.Mutex
	pend   map[uint16]*inflightProbe
	seq    atomic.Uint32

	closeOnce sync.Once
	done      chan struct{}
}

func openRawEngine(f netx.Family, src netip.Addr) (*icmpEngine, error) {
	network, listen := "ip4:icmp", "0.0.0.0"
	if f == netx.V6 {
		network, listen = "ip6:ipv6-icmp", "::"
	}
	if src.IsValid() {
		listen = src.String()
	}
	conn, err := icmp.ListenPacket(network, listen)
	if err != nil {
		return nil, err
	}
	e := &icmpEngine{
		family: f,
		conn:   conn,
		id:     uint16(os.Getpid() & 0xffff),
		pend:   make(map[uint16]*inflightProbe),
		done:   make(chan struct{}),
	}
	if f == netx.V6 {
		e.v6 = conn.IPv6PacketConn()
		var flt ipv6.ICMPFilter
		flt.SetAll(true)
		flt.Accept(ipv6.ICMPTypeEchoReply)
		flt.Accept(ipv6.ICMPTypeTimeExceeded)
		flt.Accept(ipv6.ICMPTypeDestinationUnreachable)
		_ = e.v6.SetICMPFilter(&flt)
	} else {
		e.v4 = conn.IPv4PacketConn()
	}
	go e.readLoop()
	return e, nil
}

func (e *icmpEngine) close() {
	e.closeOnce.Do(func() {
		close(e.done)
		_ = e.conn.Close()
	})
}

func (e *icmpEngine) probe(dst netip.Addr, ttl int, timeout time.Duration) (probeReply, bool) {
	seq := uint16(e.seq.Add(1) & 0xffff)
	ch := make(chan probeReply, 1)
	inf := &inflightProbe{
		dst: dst,
		ch:  ch,
	}

	e.mu.Lock()
	e.pend[seq] = inf
	e.mu.Unlock()
	defer func() {
		e.mu.Lock()
		delete(e.pend, seq)
		e.mu.Unlock()
	}()

	payload := make([]byte, 16)
	copy(payload[0:4], probeMagic[:])
	binary.BigEndian.PutUint16(payload[4:6], e.id)
	binary.BigEndian.PutUint16(payload[6:8], seq)

	var msgType icmp.Type = ipv4.ICMPTypeEcho
	if e.family == netx.V6 {
		msgType = ipv6.ICMPTypeEchoRequest
	}
	pkt, err := (&icmp.Message{
		Type: msgType,
		Code: 0,
		Body: &icmp.Echo{
			ID:   int(e.id),
			Seq:  int(seq),
			Data: payload,
		},
	}).Marshal(nil)
	if err != nil {
		return probeReply{}, false
	}

	targetAddr := &net.IPAddr{IP: dst.AsSlice()}
	e.sendMu.Lock()
	if e.family == netx.V6 {
		_ = e.v6.SetHopLimit(ttl)
	} else {
		_ = e.v4.SetTTL(ttl)
	}
	inf.sentAt = time.Now()
	_, werr := e.conn.WriteTo(pkt, targetAddr)
	e.sendMu.Unlock()
	if werr != nil {
		return probeReply{}, false
	}

	timer := time.NewTimer(timeout)
	defer timer.Stop()
	select {
	case rep := <-ch:
		return rep, true
	case <-timer.C:
		return probeReply{}, false
	case <-e.done:
		return probeReply{}, false
	}
}

func (e *icmpEngine) readLoop() {
	buf := make([]byte, 1500)
	proto := 1
	if e.family == netx.V6 {
		proto = 58
	}

	for {
		_ = e.conn.SetReadDeadline(time.Now().Add(500 * time.Millisecond))
		n, peer, err := e.conn.ReadFrom(buf)
		now := time.Now()
		if err != nil {
			select {
			case <-e.done:
				return
			default:
				continue
			}
		}
		from := extractPeerAddr(peer)
		if !from.IsValid() {
			continue
		}

		msg, err := icmp.ParseMessage(proto, buf[:n])
		if err != nil {
			continue
		}

		switch body := msg.Body.(type) {
		case *icmp.Echo:
			if uint16(body.ID) != e.id {
				continue
			}
			if len(body.Data) >= 8 && !bytes.Equal(body.Data[0:4], probeMagic[:]) {
				continue
			}
			seq := uint16(body.Seq)
			e.deliver(seq, from, netip.Addr{}, now, true)

		case *icmp.TimeExceeded:
			seq, qdst, ok := e.extractQuotedSeq(body.Data)
			if ok {
				e.deliver(seq, from, qdst, now, false)
			}

		case *icmp.DstUnreach:
			seq, qdst, ok := e.extractQuotedSeq(body.Data)
			if ok {
				e.deliver(seq, from, qdst, now, false)
			}
		}
	}
}

func (e *icmpEngine) deliver(seq uint16, from, quotedDst netip.Addr, now time.Time, final bool) {
	e.mu.Lock()
	inf := e.pend[seq]
	e.mu.Unlock()
	if inf == nil {
		return
	}
	if quotedDst.IsValid() && quotedDst != inf.dst {
		return
	}
	rtt := now.Sub(inf.sentAt)
	if rtt < 0 {
		rtt = 0
	}
	select {
	case inf.ch <- probeReply{from: from, rtt: rtt, final: final}:
	default:
	}
}

func (e *icmpEngine) extractQuotedSeq(data []byte) (uint16, netip.Addr, bool) {
	if e.family == netx.V4 {
		if len(data) < 20+8 {
			return 0, netip.Addr{}, false
		}
		ihl := int(data[0]&0x0f) * 4
		if ihl < 20 || len(data) < ihl+8 {
			return 0, netip.Addr{}, false
		}
		var dst4 [4]byte
		copy(dst4[:], data[16:20])
		qdst := netip.AddrFrom4(dst4)

		inner := data[ihl:]
		id := binary.BigEndian.Uint16(inner[4:6])
		seq := binary.BigEndian.Uint16(inner[6:8])
		if id != e.id {
			return 0, netip.Addr{}, false
		}
		return seq, qdst, true
	}

	// IPv6 header is fixed 40 bytes (ignoring rare extension headers on our own echo probes)
	if len(data) < 40+8 {
		return 0, netip.Addr{}, false
	}
	var dst6 [16]byte
	copy(dst6[:], data[24:40])
	qdst := netip.AddrFrom16(dst6)

	inner := data[40:]
	id := binary.BigEndian.Uint16(inner[4:6])
	seq := binary.BigEndian.Uint16(inner[6:8])
	if id != e.id {
		return 0, netip.Addr{}, false
	}
	return seq, qdst, true
}

func extractPeerAddr(a net.Addr) netip.Addr {
	switch v := a.(type) {
	case *net.IPAddr:
		if ip, ok := netip.AddrFromSlice(v.IP); ok {
			return ip.Unmap()
		}
	case *net.UDPAddr:
		if ip, ok := netip.AddrFromSlice(v.IP); ok {
			return ip.Unmap()
		}
	}
	return netip.Addr{}
}
