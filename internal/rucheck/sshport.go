package rucheck

import (
	"bufio"
	"context"
	"net"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/vyto4ka/vycheck/internal/netx"
)

// DetectSSHPort determines the active SSH port on the server without modifying anything.
// Priority: explicit CLI flag -> $SSH_CONNECTION -> /etc/ssh/sshd_config(.d) -> 22.
func DetectSSHPort(explicitPort int) (int, string) {
	if explicitPort > 0 && explicitPort <= 65535 {
		return explicitPort, "cli"
	}
	if p := parseSSHConnectionEnv(os.Getenv("SSH_CONNECTION")); p > 0 {
		return p, "ssh_env"
	}
	if p := readSSHDConfigPort("/etc/ssh/sshd_config", "/etc/ssh/sshd_config.d"); p > 0 {
		return p, "sshd_config"
	}
	return 22, "default"
}

// parseSSHConnectionEnv extracts the server port (4th token) from OpenSSH's SSH_CONNECTION variable:
// "<client_ip> <client_port> <server_ip> <server_port>".
func parseSSHConnectionEnv(raw string) int {
	fields := strings.Fields(strings.TrimSpace(raw))
	if len(fields) < 4 {
		return 0
	}
	p, err := strconv.Atoi(fields[3])
	if err != nil || p <= 0 || p > 65535 {
		return 0
	}
	return p
}

func readSSHDConfigPort(mainFile, dropInDir string) int {
	if entries, err := os.ReadDir(dropInDir); err == nil {
		names := make([]string, 0, len(entries))
		for _, e := range entries {
			if !e.IsDir() && strings.HasSuffix(e.Name(), ".conf") {
				names = append(names, filepath.Join(dropInDir, e.Name()))
			}
		}
		sort.Strings(names)
		for _, path := range names {
			if b, rerr := os.ReadFile(path); rerr == nil {
				if p := parseSSHDConfigPort(string(b)); p > 0 {
					return p
				}
			}
		}
	}
	if b, err := os.ReadFile(mainFile); err == nil {
		if p := parseSSHDConfigPort(string(b)); p > 0 {
			return p
		}
	}
	return 0
}

func parseSSHDConfigPort(content string) int {
	sc := bufio.NewScanner(strings.NewReader(content))
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if idx := strings.IndexByte(line, '#'); idx >= 0 {
			line = strings.TrimSpace(line[:idx])
		}
		fields := strings.Fields(line)
		if len(fields) >= 2 && strings.EqualFold(fields[0], "Port") {
			if p, err := strconv.Atoi(fields[1]); err == nil && p > 0 && p <= 65535 {
				return p
			}
		}
	}
	return 0
}

// ProbeLocalSSHBanner checks whether sshd is accepting local loopback connections on port
// and reads the public server greeting banner (e.g. "OpenSSH_9.6p1").
func ProbeLocalSSHBanner(ctx context.Context, f netx.Family, port int) (bool, string) {
	host := "127.0.0.1"
	network := "tcp4"
	if f == netx.V6 {
		host = "::1"
		network = "tcp6"
	}
	addr := net.JoinHostPort(host, strconv.Itoa(port))
	d := net.Dialer{Timeout: 150 * time.Millisecond}
	conn, err := d.DialContext(ctx, network, addr)
	if err != nil {
		return false, ""
	}
	defer func() { _ = conn.Close() }()

	_ = conn.SetReadDeadline(time.Now().Add(150 * time.Millisecond))
	buf := make([]byte, 96)
	n, _ := conn.Read(buf)
	if n <= 0 {
		return true, ""
	}
	line := strings.TrimSpace(string(buf[:n]))
	if idx := strings.IndexAny(line, "\r\n"); idx >= 0 {
		line = strings.TrimSpace(line[:idx])
	}
	if strings.HasPrefix(line, "SSH-") {
		// Convert "SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13" -> "OpenSSH_9.6p1"
		parts := strings.SplitN(line, "-", 3)
		if len(parts) == 3 {
			sw := strings.Fields(parts[2])
			if len(sw) > 0 {
				return true, sw[0]
			}
		}
		return true, line
	}
	return true, ""
}
