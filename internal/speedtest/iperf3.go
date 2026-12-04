package speedtest

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"github.com/vyto4ka/vycheck/internal/netx"
)

// ESnet iperf3 control channel state constants (from src/iperf.h).
const (
	iperfTestStart       int8 = 1
	iperfTestRunning     int8 = 2
	iperfTestEnd         int8 = 4
	iperfParamExchange   int8 = 9
	iperfCreateStreams   int8 = 10
	iperfServerTerminate int8 = 11
	iperfClientTerminate int8 = 12
	iperfExchangeResults int8 = 13
	iperfDisplayResults  int8 = 14
	iperfDone            int8 = 16
	iperfAccessDenied    int8 = -1
	iperfServerBusy      int8 = -2

	iperfCookieSize = 37
)

var ErrServerBusy = errors.New("iperf3 server busy")

// IPerf3Config configures a single directional iperf3 v3.x client run.
type IPerf3Config struct {
	Host     string
	Port     int
	Family   netx.Family
	Reverse  bool // true = Download (server sends), false = Upload (client sends)
	Streams  int
	Duration time.Duration
}

// IPerf3Result holds measured throughput, RTT, and TCP retransmits.
type IPerf3Result struct {
	Mbps        float64
	RTTMs       float64
	Retransmits int
}

type iperfParams struct {
	TCP           bool   `json:"tcp"`
	Omit          int    `json:"omit"`
	Time          int    `json:"time"`
	Parallel      int    `json:"parallel"`
	Len           int    `json:"len"`
	Reverse       bool   `json:"reverse,omitempty"`
	ClientVersion string `json:"client_version"`
}

type iperfStreamSummary struct {
	ID          int     `json:"id"`
	Bytes       uint64  `json:"bytes"`
	Retransmits int     `json:"retransmits"`
	Jitter      float64 `json:"jitter"`
	Errors      int     `json:"errors"`
	Packets     int     `json:"packets"`
	StartTime   float64 `json:"start_time"`
	EndTime     float64 `json:"end_time"`
}

type iperfExchangePayload struct {
	CPUUtilTotal        float64              `json:"cpu_util_total"`
	CPUUtilUser         float64              `json:"cpu_util_user"`
	CPUUtilSystem       float64              `json:"cpu_util_system"`
	SenderHasRetransmit int                  `json:"sender_has_retransmits"`
	Streams             []iperfStreamSummary `json:"streams"`
}

func makeCookie() [iperfCookieSize]byte {
	const alphabet = "abcdefghijklmnopqrstuvwxyz234567"
	var raw [36]byte
	_, _ = rand.Read(raw[:])
	var out [iperfCookieSize]byte
	for i := 0; i < 36; i++ {
		out[i] = alphabet[int(raw[i])%len(alphabet)]
	}
	out[36] = 0
	return out
}

// RunIPerf3 executes one iperf3 TCP test (Upload or Reverse Download) against host:port.
func RunIPerf3(ctx context.Context, stack *netx.Stack, cfg IPerf3Config) (IPerf3Result, error) {
	if cfg.Streams <= 0 {
		cfg.Streams = 4
	}
	if cfg.Duration <= 0 {
		cfg.Duration = 4 * time.Second
	}
	sec := int(cfg.Duration.Seconds())
	if sec < 2 {
		sec = 2
	}

	target := net.JoinHostPort(cfg.Host, strconv.Itoa(cfg.Port))
	t0 := time.Now()
	ctrlConn, err := stack.DialTCP(ctx, cfg.Family, target, 3500*time.Millisecond)
	connectRTT := float64(time.Since(t0).Microseconds()) / 1000.0
	if err != nil {
		return IPerf3Result{}, err
	}
	defer func() { _ = ctrlConn.Close() }()
	if tc, ok := ctrlConn.(*net.TCPConn); ok {
		_ = tc.SetNoDelay(true)
	}

	totalBudget := cfg.Duration + 7*time.Second
	_ = ctrlConn.SetDeadline(time.Now().Add(totalBudget))

	cookie := makeCookie()
	if _, err := ctrlConn.Write(cookie[:]); err != nil {
		return IPerf3Result{}, fmt.Errorf("write cookie: %w", err)
	}

	var dataConns []net.Conn
	defer func() {
		for _, c := range dataConns {
			_ = c.Close()
		}
	}()

	var totalBytes atomic.Uint64
	var totalRetrans int
	var measuredRTT float64
	var transferDur time.Duration
	var serverBytes uint64
	var serverRetrans int

	for {
		state, err := readState(ctrlConn)
		if err != nil {
			if totalBytes.Load() > 0 && transferDur > 0 {
				break
			}
			return IPerf3Result{}, err
		}

		switch state {
		case iperfAccessDenied, iperfServerBusy:
			return IPerf3Result{}, ErrServerBusy

		case iperfServerTerminate:
			return IPerf3Result{}, errors.New("server terminated test")

		case iperfParamExchange:
			params := iperfParams{
				TCP:           true,
				Omit:          0,
				Time:          sec,
				Parallel:      cfg.Streams,
				Len:           131072,
				Reverse:       cfg.Reverse,
				ClientVersion: "3.17.1",
			}
			if err := writeJSONFrame(ctrlConn, params); err != nil {
				return IPerf3Result{}, fmt.Errorf("param exchange: %w", err)
			}

		case iperfCreateStreams:
			for i := 0; i < cfg.Streams; i++ {
				dc, derr := stack.DialTCP(ctx, cfg.Family, target, 3*time.Second)
				if derr != nil {
					return IPerf3Result{}, fmt.Errorf("open stream %d: %w", i, derr)
				}
				_ = dc.SetDeadline(time.Now().Add(totalBudget))
				if _, werr := dc.Write(cookie[:]); werr != nil {
					_ = dc.Close()
					return IPerf3Result{}, fmt.Errorf("stream cookie: %w", werr)
				}
				dataConns = append(dataConns, dc)
			}

		case iperfTestStart:
			// Wait next state (TEST_RUNNING)

		case iperfTestRunning:
			runStart := time.Now()
			runCtx, cancel := context.WithTimeout(ctx, cfg.Duration)
			var wg sync.WaitGroup

			for _, dc := range dataConns {
				wg.Add(1)
				go func(c net.Conn) {
					defer wg.Done()
					buf := make([]byte, 131072)
					for {
						if runCtx.Err() != nil {
							return
						}
						_ = c.SetDeadline(time.Now().Add(1500 * time.Millisecond))
						var n int
						var ioErr error
						if cfg.Reverse {
							n, ioErr = c.Read(buf)
						} else {
							n, ioErr = c.Write(buf)
						}
						if n > 0 {
							totalBytes.Add(uint64(n))
						}
						if ioErr != nil {
							return
						}
					}
				}(dc)
			}

			<-runCtx.Done()
			cancel()
			transferDur = time.Since(runStart)

			for _, dc := range dataConns {
				rt, krtt := socketRetransmits(dc)
				totalRetrans += rt
				if krtt > 0 && measuredRTT == 0 {
					measuredRTT = krtt
				}
				if tc, ok := dc.(*net.TCPConn); ok && !cfg.Reverse {
					_ = tc.CloseWrite()
				}
			}
			wg.Wait()

			if err := writeState(ctrlConn, iperfTestEnd); err != nil {
				goto finished
			}

		case iperfExchangeResults:
			streamItems := make([]iperfStreamSummary, len(dataConns))
			perStream := uint64(0)
			if len(dataConns) > 0 {
				perStream = totalBytes.Load() / uint64(len(dataConns))
			}
			for i := range dataConns {
				streamItems[i] = iperfStreamSummary{
					ID:        i + 1,
					Bytes:     perStream,
					StartTime: 0,
					EndTime:   transferDur.Seconds(),
				}
			}
			clientRes := iperfExchangePayload{
				CPUUtilTotal:        1.0,
				SenderHasRetransmit: 1,
				Streams:             streamItems,
			}
			if err := writeJSONFrame(ctrlConn, clientRes); err != nil {
				goto finished
			}
			var srvRes iperfExchangePayload
			if err := readJSONFrame(ctrlConn, &srvRes); err == nil {
				for _, st := range srvRes.Streams {
					serverBytes += st.Bytes
					if st.Retransmits > 0 {
						serverRetrans += st.Retransmits
					}
				}
			}

		case iperfDisplayResults:
			_ = writeState(ctrlConn, iperfDone)
			goto finished

		case iperfDone, iperfClientTerminate:
			goto finished
		}
	}

finished:
	bytesUsed := totalBytes.Load()
	// For upload, server's received byte count is the true delivered goodput if available
	if !cfg.Reverse && serverBytes > 0 {
		bytesUsed = serverBytes
	}
	if cfg.Reverse && serverRetrans > 0 && totalRetrans == 0 {
		totalRetrans = serverRetrans
	}
	if transferDur <= 0 {
		return IPerf3Result{}, errors.New("zero transfer duration")
	}
	mbps := (float64(bytesUsed) * 8.0) / (transferDur.Seconds() * 1e6)
	rtt := connectRTT
	if measuredRTT > 0 {
		rtt = measuredRTT
	}
	return IPerf3Result{
		Mbps:        mbps,
		RTTMs:       rtt,
		Retransmits: totalRetrans,
	}, nil
}

func readState(r io.Reader) (int8, error) {
	var b [1]byte
	if _, err := io.ReadFull(r, b[:]); err != nil {
		return 0, err
	}
	return int8(b[0]), nil
}

func writeState(w io.Writer, s int8) error {
	var b [1]byte
	b[0] = byte(s)
	_, err := w.Write(b[:])
	return err
}

func writeJSONFrame(w io.Writer, v any) error {
	raw, err := json.Marshal(v)
	if err != nil {
		return err
	}
	var hdr [4]byte
	binary.BigEndian.PutUint32(hdr[:], uint32(len(raw)))
	if _, err := w.Write(hdr[:]); err != nil {
		return err
	}
	_, err = w.Write(raw)
	return err
}

func readJSONFrame(r io.Reader, dst any) error {
	var hdr [4]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return err
	}
	sz := binary.BigEndian.Uint32(hdr[:])
	if sz == 0 || sz > 4<<20 {
		return fmt.Errorf("invalid iperf3 json frame size %d", sz)
	}
	buf := make([]byte, sz)
	if _, err := io.ReadFull(r, buf); err != nil {
		return err
	}
	return json.Unmarshal(buf, dst)
}
