package rucheck

import (
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/vyto4ka/vycheck/internal/i18n"
	"github.com/vyto4ka/vycheck/internal/netx"
)

func TestSSHPortParsingAndLocalBanner(t *testing.T) {
	if got := parseSSHConnectionEnv("198.51.100.10 54321 203.0.113.5 2222"); got != 2222 {
		t.Fatalf("parseSSHConnectionEnv = %d, want 2222", got)
	}
	if got := parseSSHConnectionEnv("invalid"); got != 0 {
		t.Fatalf("parseSSHConnectionEnv(invalid) = %d, want 0", got)
	}

	cfg := `
# Commented Port 9999
Include /etc/ssh/sshd_config.d/*.conf
Port 49222 # inline comment
`
	if got := parseSSHDConfigPort(cfg); got != 49222 {
		t.Fatalf("parseSSHDConfigPort = %d, want 49222", got)
	}

	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer func() { _ = ln.Close() }()

	go func() {
		conn, aerr := ln.Accept()
		if aerr != nil {
			return
		}
		defer func() { _ = conn.Close() }()
		_, _ = conn.Write([]byte("SSH-2.0-OpenSSH_9.7p1 Debian-7\r\n"))
	}()

	_, portStr, _ := net.SplitHostPort(ln.Addr().String())
	port, _ := strconv.Atoi(portStr)

	open, banner := ProbeLocalSSHBanner(context.Background(), netx.V4, port)
	if !open {
		t.Fatalf("expected local SSH listener to be detected as open")
	}
	if banner != "OpenSSH_9.7p1" {
		t.Fatalf("banner = %q, want OpenSSH_9.7p1", banner)
	}
}

func TestRunAllReachableAndBlockedScenarios(t *testing.T) {
	stack, err := netx.New(netx.Options{
		Timeout: 3 * time.Second,
		DoHURL:  "off",
	})
	if err != nil {
		t.Fatalf("netx.New: %v", err)
	}

	t.Run("reachable_from_rf", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch {
			case r.URL.Path == "/check":
				w.Header().Set("Content-Type", "application/json")
				_, _ = w.Write([]byte(`{"id":"ctx-1","target":"203.0.113.77","blocked":false,"blocked_subnets":[],"cdn_providers":{},"whitelist":null,"complaints":[{"date":"2026-12-01","count":2}]}`))
			case r.URL.Path == "/subnets/203.0.113.0":
				w.Header().Set("Content-Type", "application/json")
				_, _ = w.Write([]byte(`{"status":"open","ru_ok":4,"ru_total":4,"n_checks":5,"hoster_name":"Hetzner"}`))
			case r.URL.Path == "/measurements" && r.Method == http.MethodPost:
				w.WriteHeader(http.StatusAccepted)
				_, _ = w.Write([]byte(`{"id":"gp-ok"}`))
			case r.URL.Path == "/measurements/gp-ok":
				w.Header().Set("Content-Type", "application/json")
				_, _ = w.Write([]byte(`{"status":"finished","results":[
					{"probe":{"country":"DE","city":"Falkenstein","network":"Hetzner Online","asn":24940,"tags":["datacenter-network"]},"result":{"status":"finished","stats":{"avg":9.4,"loss":0,"rcv":1}}},
					{"probe":{"country":"RU","city":"Moscow","network":"OJSC National Cable Networks","asn":42610,"tags":["eyeball-network"]},"result":{"status":"finished","stats":{"avg":42.1,"loss":0,"rcv":1}}},
					{"probe":{"country":"RU","city":"Novosibirsk","network":"MTS","asn":8359,"tags":["eyeball-network"]},"result":{"status":"finished","stats":{"avg":88.5,"loss":0,"rcv":1}}}
				]}`))
			case r.URL.Path == "/check-tcp":
				w.Header().Set("Content-Type", "application/json")
				_, _ = w.Write([]byte(`{"request_id":"ch-ok"}`))
			case r.URL.Path == "/check-result/ch-ok":
				w.Header().Set("Content-Type", "application/json")
				_, _ = w.Write([]byte(`{
					"de1.node.check-host.net":[{"address":"203.0.113.77","time":0.005}],
					"ru1.node.check-host.net":[{"address":"203.0.113.77","time":0.039}],
					"ru2.node.check-host.net":[{"address":"203.0.113.77","time":0.041}],
					"ru3.node.check-host.net":[{"address":"203.0.113.77","time":0.032}]
				}`))
			default:
				http.NotFound(w, r)
			}
		}))
		defer srv.Close()

		rep := Run(context.Background(), stack, netx.V4, "203.0.113.77", Options{
			Lang:           i18n.RU,
			SSHPort:        2222,
			SkipLocalProbe: true,
			Endpoints: Endpoints{
				CheburcheckBaseURL: srv.URL,
				GlobalpingBaseURL:  srv.URL,
				CheckHostBaseURL:   srv.URL,
				RedAtlasBaseURL:    srv.URL,
			},
		})

		if rep.Verdict != "ok" {
			t.Fatalf("Verdict = %q, want ok (summary: %s)", rep.Verdict, rep.Summary)
		}
		if rep.RUOpen != 5 || rep.RUTotal != 5 {
			t.Fatalf("RUOpen/RUTotal = %d/%d, want 5/5", rep.RUOpen, rep.RUTotal)
		}
		if !rep.EUControlOK {
			t.Fatalf("expected EUControlOK=true")
		}
		if rep.Cheburcheck.Complaints30d != 2 {
			t.Fatalf("Complaints30d = %d, want 2", rep.Cheburcheck.Complaints30d)
		}
		if rep.SubnetStatus != "203.0.113.0/24: open (4/4 RU)" {
			t.Fatalf("SubnetStatus = %q", rep.SubnetStatus)
		}
	})

	t.Run("blocked_from_rf_open_from_eu_with_sse", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch {
			case r.URL.Path == "/check":
				w.Header().Set("Content-Type", "application/json")
				_, _ = w.Write([]byte(`{"id":"ctx-blk","target":"104.16.132.229","blocked":true,"blocked_subnets":["104.16.0.0/14"],"cdn_providers":{"cloudflare":[{"provider":"cloudflare","cidr":"104.16.0.0/14"}]},"whitelist":null,"complaints":[]}`))
			case r.URL.Path == "/probe/ctx-blk":
				if r.Header.Get("Authorization") != "Bearer test-token" {
					w.WriteHeader(http.StatusForbidden)
					return
				}
				w.Header().Set("Content-Type", "text/event-stream")
				_, _ = w.Write([]byte("event: started\ndata: {\"online_probes\":1}\n\nevent: result\ndata: {\"region\":\"Moscow\",\"provider\":\"MTS\",\"verdicts\":[\"tspu_block\"]}\n\nevent: done\ndata: {\"status\":\"done\"}\n\n"))
			case r.URL.Path == "/measurements" && r.Method == http.MethodPost:
				w.WriteHeader(http.StatusAccepted)
				_, _ = w.Write([]byte(`{"id":"gp-blk"}`))
			case r.URL.Path == "/measurements/gp-blk":
				w.Header().Set("Content-Type", "application/json")
				_, _ = w.Write([]byte(`{"status":"finished","results":[
					{"probe":{"country":"DE","city":"Frankfurt","network":"Hetzner","asn":24940},"result":{"status":"finished","stats":{"avg":4.2,"loss":0,"rcv":1}}},
					{"probe":{"country":"RU","city":"Moscow","network":"MTS","asn":8359,"tags":["eyeball-network"]},"result":{"status":"finished","stats":{"avg":null,"loss":100,"rcv":0}}}
				]}`))
			case r.URL.Path == "/check-tcp":
				w.Header().Set("Content-Type", "application/json")
				_, _ = w.Write([]byte(`{"request_id":"ch-blk"}`))
			case r.URL.Path == "/check-result/ch-blk":
				w.Header().Set("Content-Type", "application/json")
				_, _ = w.Write([]byte(`{
					"de1.node.check-host.net":[{"address":"104.16.132.229","time":0.004}],
					"ru1.node.check-host.net":[{"error":"Connection timed out"}],
					"ru2.node.check-host.net":[{"error":"Connection timed out"}],
					"ru3.node.check-host.net":[{"error":"Connection timed out"}]
				}`))
			default:
				http.NotFound(w, r)
			}
		}))
		defer srv.Close()

		rep := Run(context.Background(), stack, netx.V4, "104.16.132.229", Options{
			Lang:             i18n.RU,
			SSHPort:          22,
			CheburcheckToken: "test-token",
			SkipLocalProbe:   true,
			Endpoints: Endpoints{
				CheburcheckBaseURL: srv.URL,
				GlobalpingBaseURL:  srv.URL,
				CheckHostBaseURL:   srv.URL,
				RedAtlasBaseURL:    srv.URL,
			},
		})

		if rep.Verdict != "blocked_ru" {
			t.Fatalf("Verdict = %q, want blocked_ru", rep.Verdict)
		}
		if !rep.Cheburcheck.Blocked || len(rep.Cheburcheck.CDNRestricted) == 0 {
			t.Fatalf("expected Cheburcheck Blocked + CDNRestricted, got %+v", rep.Cheburcheck)
		}
		if len(rep.Cheburcheck.ScannerVerdicts) != 1 || !strings.Contains(rep.Cheburcheck.ScannerVerdicts[0], "tspu_block") {
			t.Fatalf("expected SSE scanner verdict tspu_block, got %+v", rep.Cheburcheck.ScannerVerdicts)
		}
	})

	t.Run("firewall_closed_everywhere", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch {
			case r.URL.Path == "/check":
				w.Header().Set("Content-Type", "application/json")
				_, _ = w.Write([]byte(`{"id":"ctx-fw","target":"198.51.100.9","blocked":false,"blocked_subnets":[],"cdn_providers":{},"complaints":[]}`))
			case r.URL.Path == "/measurements" && r.Method == http.MethodPost:
				w.WriteHeader(http.StatusAccepted)
				_, _ = w.Write([]byte(`{"id":"gp-fw"}`))
			case r.URL.Path == "/measurements/gp-fw":
				w.Header().Set("Content-Type", "application/json")
				_, _ = w.Write([]byte(`{"status":"finished","results":[
					{"probe":{"country":"DE","city":"Frankfurt","network":"Hetzner","asn":24940},"result":{"status":"finished","stats":{"avg":null,"loss":100,"rcv":0}}},
					{"probe":{"country":"RU","city":"Moscow","network":"MTS","asn":8359,"tags":["eyeball-network"]},"result":{"status":"finished","stats":{"avg":null,"loss":100,"rcv":0}}}
				]}`))
			case r.URL.Path == "/check-tcp":
				w.Header().Set("Content-Type", "application/json")
				_, _ = w.Write([]byte(`{"request_id":"ch-fw"}`))
			case r.URL.Path == "/check-result/ch-fw":
				w.Header().Set("Content-Type", "application/json")
				_, _ = w.Write([]byte(`{
					"de1.node.check-host.net":[{"error":"Connection timed out"}],
					"ru1.node.check-host.net":[{"error":"Connection timed out"}],
					"ru2.node.check-host.net":[{"error":"Connection timed out"}],
					"ru3.node.check-host.net":[{"error":"Connection timed out"}]
				}`))
			default:
				http.NotFound(w, r)
			}
		}))
		defer srv.Close()

		rep := Run(context.Background(), stack, netx.V4, "198.51.100.9", Options{
			Lang:           i18n.RU,
			SSHPort:        22,
			SkipLocalProbe: true,
			Endpoints: Endpoints{
				CheburcheckBaseURL: srv.URL,
				GlobalpingBaseURL:  srv.URL,
				CheckHostBaseURL:   srv.URL,
				RedAtlasBaseURL:    srv.URL,
			},
		})

		if rep.Verdict != "closed_firewall" {
			t.Fatalf("Verdict = %q, want closed_firewall", rep.Verdict)
		}
	})
}
