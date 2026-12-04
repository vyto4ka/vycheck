package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/vyto4ka/vycheck/internal/i18n"
	"github.com/vyto4ka/vycheck/internal/model"
	"github.com/vyto4ka/vycheck/internal/render"
	"github.com/vyto4ka/vycheck/internal/runner"
	"github.com/vyto4ka/vycheck/internal/version"
)

type cliOptions struct {
	mode        model.Mode
	modeSet     bool
	lang        i18n.Lang
	onlyV4      bool
	onlyV6      bool
	iface       string
	expectCC    string
	maskIP      bool
	sshPort     int
	cheburToken string
	jsonOut     bool
	detail      bool
	quiet       bool
	timeoutSec  int
	selfUnlink  bool
	stageDir    string
	showVer     bool
	showHelp    bool
}

func main() {
	opts, err := parseArgs(os.Args[1:])
	// Perform self-unlink FIRST if requested by launcher, even before normal flag handling,
	// so the binary and staging directory vanish from the filesystem within milliseconds of execve().
	if opts.selfUnlink {
		unlinkSelf(opts.stageDir)
	}
	if err != nil {
		_, _ = fmt.Fprintf(os.Stderr, "vycheck: %v\n", err)
		printUsage(os.Stderr, i18n.RU)
		os.Exit(2)
	}
	if opts.showHelp {
		printUsage(os.Stdout, opts.lang)
		return
	}
	if opts.showVer {
		fmt.Printf("vycheck %s (%s, %s)\n", version.Version, version.Commit, version.Date)
		return
	}

	mode := opts.mode
	if !opts.modeSet {
		if opts.jsonOut || opts.quiet {
			mode = model.ModeMin
		} else {
			mode = render.SelectModeInteractive(opts.lang, os.Stderr)
		}
	}

	testV4, testV6 := true, true
	if opts.onlyV4 && !opts.onlyV6 {
		testV6 = false
	} else if opts.onlyV6 && !opts.onlyV4 {
		testV4 = false
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM, syscall.SIGHUP)
	defer stop()

	var prog io.Writer
	if !opts.quiet && !opts.jsonOut && render.IsTerminalFile(os.Stderr) {
		prog = os.Stderr
	}

	cheburToken := opts.cheburToken
	if cheburToken == "" {
		cheburToken = os.Getenv("CHEBURCHECK_TOKEN")
	}

	rep, err := runner.Run(ctx, runner.Config{
		Mode:             mode,
		Lang:             opts.lang,
		IPv4:             testV4,
		IPv6:             testV6,
		Interface:        opts.iface,
		ExpectCC:         opts.expectCC,
		MaskIP:           opts.maskIP,
		SSHPort:          opts.sshPort,
		CheburcheckToken: cheburToken,
		Timeout:          time.Duration(opts.timeoutSec) * time.Second,
		ProgressTo:       prog,
	})
	if err != nil {
		_, _ = fmt.Fprintf(os.Stderr, "vycheck: %v\n", err)
		os.Exit(1)
	}

	if opts.jsonOut {
		if err := render.WriteJSON(os.Stdout, rep); err != nil {
			_, _ = fmt.Fprintf(os.Stderr, "vycheck: json encode: %v\n", err)
			os.Exit(1)
		}
		return
	}

	useColor := render.IsTerminalFile(os.Stdout) && os.Getenv("NO_COLOR") == ""
	render.WriteTerminal(os.Stdout, rep, render.Options{
		Lang:   opts.lang,
		Color:  useColor,
		MaskIP: opts.maskIP,
		Detail: opts.detail,
	})
}

func unlinkSelf(stageDir string) {
	if exe, err := os.Executable(); err == nil && exe != "" {
		_ = os.Remove(exe)
	}
	if stageDir != "" && stageDir != "/" && stageDir != "/tmp" && stageDir != "/dev/shm" && stageDir != "/var/tmp" {
		_ = os.RemoveAll(stageDir)
	}
}

func parseArgs(args []string) (cliOptions, error) {
	opts := cliOptions{
		lang:       i18n.RU,
		maskIP:     true,
		timeoutSec: 7,
	}

	nextVal := func(i *int, flagName string) (string, error) {
		if *i+1 >= len(args) {
			return "", fmt.Errorf("flag %s requires a value", flagName)
		}
		*i++
		return args[*i], nil
	}

	parsePort := func(v string) (int, error) {
		var p int
		if _, err := fmt.Sscanf(v, "%d", &p); err != nil || p <= 0 || p > 65535 {
			return 0, errors.New("ssh-port must be between 1 and 65535")
		}
		return p, nil
	}

	for i := 0; i < len(args); i++ {
		arg := args[i]
		if k, v, hasEq := strings.Cut(arg, "="); hasEq && strings.HasPrefix(k, "-") {
			switch k {
			case "-m", "--mode":
				m, ok := model.ParseMode(strings.ToLower(v))
				if !ok {
					return opts, fmt.Errorf("unknown mode %q (use min, med, or full)", v)
				}
				opts.mode = m
				opts.modeSet = true
				continue
			case "-l", "--lang":
				l, ok := i18n.ParseLang(v)
				if !ok {
					return opts, fmt.Errorf("unknown language %q (use ru or en)", v)
				}
				opts.lang = l
				continue
			case "-i", "--interface":
				opts.iface = v
				continue
			case "--expect-country":
				opts.expectCC = v
				continue
			case "--ssh-port":
				p, err := parsePort(v)
				if err != nil {
					return opts, err
				}
				opts.sshPort = p
				continue
			case "--chebur-token":
				opts.cheburToken = v
				continue
			case "-t", "--timeout":
				var n int
				if _, err := fmt.Sscanf(v, "%d", &n); err != nil || n <= 0 {
					return opts, errors.New("timeout must be positive seconds")
				}
				opts.timeoutSec = n
				continue
			case "--stage-dir":
				opts.stageDir = v
				continue
			}
		}

		switch arg {
		case "-m", "--mode":
			v, err := nextVal(&i, arg)
			if err != nil {
				return opts, err
			}
			m, ok := model.ParseMode(strings.ToLower(v))
			if !ok {
				return opts, fmt.Errorf("unknown mode %q (use min, med, or full)", v)
			}
			opts.mode = m
			opts.modeSet = true
		case "min", "med", "full":
			m, _ := model.ParseMode(arg)
			opts.mode = m
			opts.modeSet = true
		case "-l", "--lang":
			v, err := nextVal(&i, arg)
			if err != nil {
				return opts, err
			}
			l, ok := i18n.ParseLang(v)
			if !ok {
				return opts, fmt.Errorf("unknown language %q (use ru or en)", v)
			}
			opts.lang = l
		case "-4", "--ipv4":
			opts.onlyV4 = true
		case "-6", "--ipv6":
			opts.onlyV6 = true
		case "-i", "--interface":
			v, err := nextVal(&i, arg)
			if err != nil {
				return opts, err
			}
			opts.iface = v
		case "--expect-country":
			v, err := nextVal(&i, arg)
			if err != nil {
				return opts, err
			}
			opts.expectCC = v
		case "--ssh-port":
			v, err := nextVal(&i, arg)
			if err != nil {
				return opts, err
			}
			p, err := parsePort(v)
			if err != nil {
				return opts, err
			}
			opts.sshPort = p
		case "--chebur-token":
			v, err := nextVal(&i, arg)
			if err != nil {
				return opts, err
			}
			opts.cheburToken = v
		case "--mask":
			opts.maskIP = true
		case "--show-ip", "--no-mask":
			opts.maskIP = false
		case "-j", "--json":
			opts.jsonOut = true
		case "-d", "--detail":
			opts.detail = true
		case "-q", "--quiet":
			opts.quiet = true
		case "-t", "--timeout":
			v, err := nextVal(&i, arg)
			if err != nil {
				return opts, err
			}
			var n int
			if _, err := fmt.Sscanf(v, "%d", &n); err != nil || n <= 0 {
				return opts, errors.New("timeout must be positive seconds")
			}
			opts.timeoutSec = n
		case "--self-unlink":
			opts.selfUnlink = true
		case "--stage-dir":
			v, err := nextVal(&i, arg)
			if err != nil {
				return opts, err
			}
			opts.stageDir = v
		case "-v", "--version":
			opts.showVer = true
		case "-h", "--help":
			opts.showHelp = true
		default:
			return opts, fmt.Errorf("unknown argument %q", arg)
		}
	}
	return opts, nil
}

func printUsage(w io.Writer, lang i18n.Lang) {
	if lang == i18n.EN {
		_, _ = fmt.Fprint(w, `Usage: vycheck [options]

Modes:
  -m, --mode min|med|full   Diagnostic mode (interactive menu on TTY, min otherwise)

Options:
  -l, --lang ru|en          Output language (default: ru)
  -4, --ipv4                Test IPv4 only
  -6, --ipv6                Test IPv6 only
  -i, --interface IF|IP     Bind sockets to network interface or local source IP
      --expect-country CC   Highlight mismatch against declared ISO-2 country (e.g. DE)
      --ssh-port PORT       Override SSH TCP port for inbound RF reachability check
      --chebur-token TOKEN  Optional Cheburcheck.ru scanner token (or $CHEBURCHECK_TOKEN)
      --show-ip             Show full public IP without masking the last octet (*)
  -d, --detail              Show per-hop MTR trace table
  -j, --json                Output structured JSON report
  -t, --timeout SEC         Per-request network timeout in seconds (default: 7)
  -q, --quiet               Suppress live progress line
  -v, --version             Print version
  -h, --help                Show help
`)
		return
	}
	_, _ = fmt.Fprint(w, `Использование: vycheck [опции]

Режимы:
  -m, --mode min|med|full   Режим проверки (меню выбора в TTY, иначе min)

Опции:
  -l, --lang ru|en          Язык вывода (по умолчанию: ru)
  -4, --ipv4                Проверять только IPv4
  -6, --ipv6                Проверять только IPv6
  -i, --interface IF|IP     Привязать трафик к сетевому интерфейсу или локальному IP
      --expect-country CC   Сверить реальный регион с заявленным хостером (например, DE)
      --ssh-port PORT       Задать TCP-порт SSH для проверки доступности из РФ
      --chebur-token TOKEN  Токен сканеров Cheburcheck.ru (или $CHEBURCHECK_TOKEN)
      --show-ip             Показать полный IP без маскировки последнего октета (*)
  -d, --detail              Показать полную таблицу хопов MTR
  -j, --json                Вывести отчёт в формате JSON
  -t, --timeout SEC         Таймаут одного сетевого запроса в секундах (по умолчанию: 7)
  -q, --quiet               Скрыть строку прогресса
  -v, --version             Показать версию
  -h, --help                Показать справку
`)
}
