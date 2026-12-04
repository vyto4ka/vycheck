package main

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/vyto4ka/vycheck/internal/i18n"
	"github.com/vyto4ka/vycheck/internal/model"
)

func TestParseArgs(t *testing.T) {
	defOpts, err := parseArgs(nil)
	if err != nil {
		t.Fatalf("parseArgs(nil) error: %v", err)
	}
	if !defOpts.maskIP {
		t.Fatal("expected maskIP=true by default")
	}

	opts, err := parseArgs([]string{"-m", "med", "-l", "en", "-4", "--expect-country=DE", "--ssh-port", "2222", "--chebur-token=tok123", "--show-ip", "--json", "-t", "5"})
	if err != nil {
		t.Fatalf("parseArgs error: %v", err)
	}
	if opts.mode != model.ModeMed || !opts.modeSet || opts.lang != i18n.EN || !opts.onlyV4 || opts.expectCC != "DE" || opts.sshPort != 2222 || opts.cheburToken != "tok123" || opts.maskIP || !opts.jsonOut || opts.timeoutSec != 5 {
		t.Fatalf("unexpected parsed options: %+v", opts)
	}

	if _, err := parseArgs([]string{"-m", "invalid"}); err == nil {
		t.Fatal("expected error on invalid mode")
	}
	if _, err := parseArgs([]string{"--ssh-port", "70000"}); err == nil {
		t.Fatal("expected error on invalid ssh-port")
	}
}

func TestLauncherScriptZeroTraceAndSHA256(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("Linux launcher test only")
	}
	arch := runtime.GOARCH
	if arch != "amd64" && arch != "arm64" {
		t.Skip("unsupported test arch")
	}

	buildDir := t.TempDir()
	binPath := filepath.Join(buildDir, "vycheck")
	buildCmd := exec.Command("go", "build", "-o", binPath, ".")
	buildCmd.Env = append(os.Environ(), "CGO_ENABLED=0")
	if out, err := buildCmd.CombinedOutput(); err != nil {
		t.Fatalf("go build failed: %v\n%s", err, out)
	}

	binData, err := os.ReadFile(binPath)
	if err != nil {
		t.Fatalf("read binary: %v", err)
	}

	var tarGzBuf bytes.Buffer
	gzw := gzip.NewWriter(&tarGzBuf)
	tw := tar.NewWriter(gzw)
	if err := tw.WriteHeader(&tar.Header{
		Name: "vycheck",
		Mode: 0755,
		Size: int64(len(binData)),
	}); err != nil {
		t.Fatalf("tar header: %v", err)
	}
	if _, err := tw.Write(binData); err != nil {
		t.Fatalf("tar write: %v", err)
	}
	_ = tw.Close()
	_ = gzw.Close()

	assetName := fmt.Sprintf("vycheck_linux_%s.tar.gz", arch)
	archiveBytes := tarGzBuf.Bytes()
	sum := sha256.Sum256(archiveBytes)
	goodSums := fmt.Sprintf("%s  %s\n", hex.EncodeToString(sum[:]), assetName)
	badSums := fmt.Sprintf("%s  %s\n", strings.Repeat("0", 64), assetName)

	var serveBadSum atomic.Bool
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/" + assetName:
			_, _ = w.Write(archiveBytes)
		case "/checksums.txt":
			if serveBadSum.Load() {
				_, _ = w.Write([]byte(badSums))
			} else {
				_, _ = w.Write([]byte(goodSums))
			}
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	scriptPath := filepath.Clean("../../scripts/vycheck.sh")
	stageParent := t.TempDir()

	// 1. Valid SHA-256 + --self-unlink zero-trace run
	cmdOK := exec.Command("sh", scriptPath, "--version")
	cmdOK.Env = append(os.Environ(),
		"VYCHECK_BASE_URL="+srv.URL,
		"TMPDIR="+stageParent,
	)
	out, err := cmdOK.CombinedOutput()
	if err != nil {
		t.Fatalf("vycheck.sh --version failed: %v\n%s", err, out)
	}
	if !strings.Contains(string(out), "vycheck ") {
		t.Fatalf("unexpected output: %s", out)
	}
	leftovers, _ := os.ReadDir(stageParent)
	if len(leftovers) != 0 {
		t.Fatalf("expected 0 leftover files in TMPDIR, found: %v", leftovers)
	}

	// 2. Tampered SHA-256 must fail and still clean up staging directory
	serveBadSum.Store(true)
	cmdBad := exec.Command("sh", scriptPath, "--version")
	cmdBad.Env = append(os.Environ(),
		"VYCHECK_BASE_URL="+srv.URL,
		"TMPDIR="+stageParent,
	)
	if err := cmdBad.Run(); err == nil {
		t.Fatal("expected vycheck.sh to reject tampered SHA-256 archive")
	}
	leftovers2, _ := os.ReadDir(stageParent)
	if len(leftovers2) != 0 {
		t.Fatalf("expected cleanup on SHA-256 failure, found: %v", leftovers2)
	}
}
