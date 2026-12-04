package speedtest

import (
	"bytes"
	"context"
	"crypto/tls"
	"io"
	"net"
	"net/http"
	"sync"
	"sync/atomic"
	"time"

	"github.com/vyto4ka/vycheck/internal/netx"
)

// HTTPSpeedEndpoints defines URLs for an HTTPS:443 speed probe (Cloudflare or LibreSpeed/Ookla HTTP).
type HTTPSpeedEndpoints struct {
	PingURL     string
	DownloadURL string
	UploadURL   string
}

// DefaultCloudflareSpeed returns Cloudflare's anycast HTTPS:443 speed endpoints.
func DefaultCloudflareSpeed() HTTPSpeedEndpoints {
	return HTTPSpeedEndpoints{
		PingURL:     "https://speed.cloudflare.com/__down?bytes=0",
		DownloadURL: "https://speed.cloudflare.com/__down?bytes=25000000",
		UploadURL:   "https://speed.cloudflare.com/__up",
	}
}

// HTTPSpeedResult holds HTTPS:443 throughput, RTT, and TCP retransmits.
type HTTPSpeedResult struct {
	DownloadMbps float64
	UploadMbps   float64
	RTTMs        float64
	Retransmits  int
}

// RunHTTPSpeed benchmarks multi-stream HTTPS:443 download & upload throughput, capturing TCP retransmits.
func RunHTTPSpeed(ctx context.Context, stack *netx.Stack, f netx.Family, eps HTTPSpeedEndpoints, streams int, dur time.Duration) (HTTPSpeedResult, error) {
	if streams <= 0 {
		streams = 4
	}
	if dur <= 0 {
		dur = 4 * time.Second
	}

	var mu sync.Mutex
	var trackedConns []net.Conn

	tr := &http.Transport{
		DialContext: func(dctx context.Context, _, addr string) (net.Conn, error) {
			c, err := stack.DialTCP(dctx, f, addr, 4*time.Second)
			if err == nil {
				mu.Lock()
				trackedConns = append(trackedConns, c)
				mu.Unlock()
			}
			return c, err
		},
		TLSHandshakeTimeout: 4 * time.Second,
		MaxIdleConnsPerHost: streams * 2,
		TLSClientConfig:     &tls.Config{MinVersion: tls.VersionTLS12},
	}
	client := &http.Client{Transport: tr}
	defer tr.CloseIdleConnections()

	// 1. Unloaded RTT check on warm connection
	var rttMs float64
	pctx, pcancel := context.WithTimeout(ctx, 4*time.Second)
	if req, err := http.NewRequestWithContext(pctx, http.MethodGet, eps.PingURL, nil); err == nil {
		req.Header.Set("User-Agent", netx.DefaultBrowserUA)
		if resp, err := client.Do(req); err == nil {
			_, _ = io.Copy(io.Discard, resp.Body)
			_ = resp.Body.Close()
			// Second request measures pure HTTP RTT over warm TLS session
			t0 := time.Now()
			if req2, err2 := http.NewRequestWithContext(pctx, http.MethodGet, eps.PingURL, nil); err2 == nil {
				if resp2, err2 := client.Do(req2); err2 == nil {
					_, _ = io.Copy(io.Discard, resp2.Body)
					_ = resp2.Body.Close()
					rttMs = float64(time.Since(t0).Microseconds()) / 1000.0
				}
			}
		}
	}
	pcancel()

	// 2. Multi-stream Download
	var downBytes atomic.Uint64
	dlStart := time.Now()
	dlCtx, dlCancel := context.WithTimeout(ctx, dur)
	var wg sync.WaitGroup
	for i := 0; i < streams; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			buf := make([]byte, 65536)
			for dlCtx.Err() == nil {
				req, err := http.NewRequestWithContext(dlCtx, http.MethodGet, eps.DownloadURL, nil)
				if err != nil {
					return
				}
				req.Header.Set("User-Agent", netx.DefaultBrowserUA)
				resp, err := client.Do(req)
				if err != nil {
					return
				}
				for {
					n, rerr := resp.Body.Read(buf)
					if n > 0 {
						downBytes.Add(uint64(n))
					}
					if rerr != nil {
						break
					}
				}
				_ = resp.Body.Close()
			}
		}()
	}
	wg.Wait()
	dlCancel()
	dlElapsed := time.Since(dlStart)

	// 3. Multi-stream Upload
	var upBytes atomic.Uint64
	upStart := time.Now()
	upCtx, upCancel := context.WithTimeout(ctx, dur)
	chunk := bytes.Repeat([]byte("V"), 2*1024*1024) // 2 MiB reusable payload
	for i := 0; i < streams; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for upCtx.Err() == nil {
				cr := &countingReader{data: chunk, count: &upBytes}
				req, err := http.NewRequestWithContext(upCtx, http.MethodPost, eps.UploadURL, cr)
				if err != nil {
					return
				}
				req.ContentLength = int64(len(chunk))
				req.Header.Set("User-Agent", netx.DefaultBrowserUA)
				req.Header.Set("Content-Type", "application/octet-stream")
				resp, err := client.Do(req)
				if err != nil {
					return
				}
				_, _ = io.Copy(io.Discard, resp.Body)
				_ = resp.Body.Close()
			}
		}()
	}
	wg.Wait()
	upCancel()
	upElapsed := time.Since(upStart)

	totalRetrans := 0
	mu.Lock()
	for _, c := range trackedConns {
		rt, krtt := socketRetransmits(c)
		totalRetrans += rt
		if rttMs == 0 && krtt > 0 {
			rttMs = krtt
		}
	}
	mu.Unlock()

	var dlMbps, ulMbps float64
	if dlElapsed > 0 {
		dlMbps = (float64(downBytes.Load()) * 8.0) / (dlElapsed.Seconds() * 1e6)
	}
	if upElapsed > 0 {
		ulMbps = (float64(upBytes.Load()) * 8.0) / (upElapsed.Seconds() * 1e6)
	}
	return HTTPSpeedResult{
		DownloadMbps: dlMbps,
		UploadMbps:   ulMbps,
		RTTMs:        rttMs,
		Retransmits:  totalRetrans,
	}, nil
}

type countingReader struct {
	data  []byte
	off   int
	count *atomic.Uint64
}

func (c *countingReader) Read(p []byte) (int, error) {
	if c.off >= len(c.data) {
		return 0, io.EOF
	}
	n := copy(p, c.data[c.off:])
	c.off += n
	c.count.Add(uint64(n))
	return n, nil
}
