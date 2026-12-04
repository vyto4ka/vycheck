package speedtest

import (
	"context"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"sync"
	"testing"
	"time"

	"github.com/vyto4ka/vycheck/internal/i18n"
	"github.com/vyto4ka/vycheck/internal/netx"
)

// startMockIPerf3Server speaks the ESnet iperf3 v3.x control + data wire protocol on 127.0.0.1:0.
func startMockIPerf3Server(t *testing.T, busy bool) int {
	t.Helper()
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("Listen: %v", err)
	}
	t.Cleanup(func() { _ = ln.Close() })

	go func() {
		for {
			ctrl, aerr := ln.Accept()
			if aerr != nil {
				return
			}
			if busy {
				_ = writeState(ctrl, iperfServerBusy)
				_ = ctrl.Close()
				continue
			}

			var cookie [iperfCookieSize]byte
			if _, err := io.ReadFull(ctrl, cookie[:]); err != nil {
				_ = ctrl.Close()
				continue
			}
			if err := writeState(ctrl, iperfParamExchange); err != nil {
				_ = ctrl.Close()
				continue
			}
			var params iperfParams
			if err := readJSONFrame(ctrl, &params); err != nil {
				_ = ctrl.Close()
				continue
			}
			if err := writeState(ctrl, iperfCreateStreams); err != nil {
				_ = ctrl.Close()
				continue
			}

			streams := make([]net.Conn, 0, params.Parallel)
			for i := 0; i < params.Parallel; i++ {
				sc, serr := ln.Accept()
				if serr != nil {
					break
				}
				var sck [iperfCookieSize]byte
				_, _ = io.ReadFull(sc, sck[:])
				streams = append(streams, sc)
			}

			_ = writeState(ctrl, iperfTestStart)
			_ = writeState(ctrl, iperfTestRunning)

			doneCh := make(chan struct{})
			var wg sync.WaitGroup
			for _, sc := range streams {
				wg.Add(1)
				go func(c net.Conn) {
					defer wg.Done()
					buf := make([]byte, 65536)
					for {
						select {
						case <-doneCh:
							return
						default:
						}
						_ = c.SetDeadline(time.Now().Add(200 * time.Millisecond))
						if params.Reverse {
							if _, werr := c.Write(buf); werr != nil {
								return
							}
						} else {
							if _, rerr := c.Read(buf); rerr != nil {
								return
							}
						}
					}
				}(sc)
			}

			// Wait for client TEST_END (4)
			_, _ = readState(ctrl)
			close(doneCh)
			for _, sc := range streams {
				_ = sc.Close()
			}
			wg.Wait()

			_ = writeState(ctrl, iperfExchangeResults)
			var cliRes iperfExchangePayload
			_ = readJSONFrame(ctrl, &cliRes)
			_ = writeJSONFrame(ctrl, iperfExchangePayload{
				CPUUtilTotal: 1.0,
				Streams: []iperfStreamSummary{
					{ID: 1, Bytes: 8 * 1024 * 1024, EndTime: 0.25},
				},
			})
			_ = writeState(ctrl, iperfDisplayResults)
			_, _ = readState(ctrl)
			_ = ctrl.Close()
		}
	}()

	_, portStr, _ := net.SplitHostPort(ln.Addr().String())
	p, _ := strconv.Atoi(portStr)
	return p
}

func TestIPerf3AndHubFailover(t *testing.T) {
	busyPort := startMockIPerf3Server(t, true)
	goodPort := startMockIPerf3Server(t, false)

	httpsSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/ping":
			w.WriteHeader(http.StatusOK)
		case "/down":
			buf := make([]byte, 256*1024)
			_, _ = w.Write(buf)
		case "/up":
			_, _ = io.Copy(io.Discard, r.Body)
			w.WriteHeader(http.StatusOK)
		}
	}))
	defer httpsSrv.Close()

	stack, err := netx.New(netx.Options{Timeout: 3 * time.Second, DoHURL: "off"})
	if err != nil {
		t.Fatalf("netx.New: %v", err)
	}

	rep := Run(context.Background(), stack, Options{
		Family:   netx.V4,
		Lang:     i18n.RU,
		Duration: 250 * time.Millisecond,
		Streams:  2,
		HTTPS: &HTTPSpeedEndpoints{
			PingURL:     httpsSrv.URL + "/ping",
			DownloadURL: httpsSrv.URL + "/down",
			UploadURL:   httpsSrv.URL + "/up",
		},
		Hubs: []Hub{
			{
				ID: "ru_msk", Name: "Moscow", RegionGroup: "RU", Location: "Moscow, RU",
				Candidates: []EndpointCandidate{
					{Label: "Busy Node", Host: "127.0.0.1", PortMin: busyPort, PortMax: busyPort},
					{Label: "Good Node", Host: "127.0.0.1", PortMin: goodPort, PortMax: goodPort},
				},
			},
		},
	})

	if len(rep.Nodes) != 2 {
		t.Fatalf("expected 2 speed nodes (HTTPS + RU hub), got %d", len(rep.Nodes))
	}
	if rep.Nodes[0].Status != "ok" || rep.Nodes[0].DownloadMbps <= 0 {
		t.Fatalf("HTTPS speed node failed: %+v", rep.Nodes[0])
	}
	if rep.Nodes[1].Status != "ok" || rep.Nodes[1].DownloadMbps <= 0 || rep.Nodes[1].UploadMbps <= 0 {
		t.Fatalf("RU hub failover to Good Node failed: %+v", rep.Nodes[1])
	}
}
