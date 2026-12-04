package render

import (
	"bufio"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/vyto4ka/vycheck/internal/i18n"
	"github.com/vyto4ka/vycheck/internal/model"
)

// IsTerminalFile reports whether f is a character device (interactive TTY).
func IsTerminalFile(f *os.File) bool {
	if f == nil {
		return false
	}
	st, err := f.Stat()
	if err != nil {
		return false
	}
	return (st.Mode() & os.ModeCharDevice) != 0
}

// SelectModeInteractive prompts on TTY inside a compact 76-col TUI frame; returns ModeMin without TTY.
func SelectModeInteractive(lang i18n.Lang, out io.Writer) model.Mode {
	if !IsTerminalFile(os.Stdout) {
		return model.ModeMin
	}

	var in *os.File
	var closeIn bool
	if IsTerminalFile(os.Stdin) {
		in = os.Stdin
	} else if tty, err := os.Open("/dev/tty"); err == nil {
		in = tty
		closeIn = true
	} else {
		return model.ModeMin
	}
	if closeIn {
		defer func() { _ = in.Close() }()
	}

	pal := palette{on: os.Getenv("NO_COLOR") == ""}

	if lang == i18n.EN {
		_, _ = fmt.Fprintln(out, boxTop("vycheck · Server Diagnostic", pal))
		_, _ = fmt.Fprintln(out, boxRow(pal.boldCy("[1] min ")+"  Google DB, GeoIP, RF SSH, services, DNS v4/v6 (~7s) "+pal.dim("[default]"), pal))
		_, _ = fmt.Fprintln(out, boxRow(pal.boldCy("[2] med ")+"  Full net: risk/DNSBL, BBR, EU+RU MTR & speedtest (~45s)", pal))
		_, _ = fmt.Fprintln(out, boxRow(pal.boldCy("[3] full")+"  All above + CPU (% core, steal%), AEAD, RAM & disk (~85s)", pal))
		_, _ = fmt.Fprintln(out, boxBottom(pal))
		_, _ = fmt.Fprint(out, "Select mode [1-3, Enter=1]: ")
	} else {
		_, _ = fmt.Fprintln(out, boxTop("vycheck · диагностика сервера", pal))
		_, _ = fmt.Fprintln(out, boxRow(pal.boldCy("[1] min ")+"  БД Google, GeoIP, SSH из РФ, сервисы, DNS, ASN (~7с) "+pal.dim("[Enter]"), pal))
		_, _ = fmt.Fprintln(out, boxRow(pal.boldCy("[2] med ")+"  Вся сеть: риск/DNSBL, BBR, трассы и скорость ЕС+РФ (~45с)", pal))
		_, _ = fmt.Fprintln(out, boxRow(pal.boldCy("[3] full")+"  Всё выше + CPU (% ядра, steal%), AEAD, RAM и диск (~85с)", pal))
		_, _ = fmt.Fprintln(out, boxBottom(pal))
		_, _ = fmt.Fprint(out, "Выбор [1-3, Enter=1]: ")
	}

	reader := bufio.NewReader(in)
	line, _ := reader.ReadString('\n')
	_, _ = fmt.Fprintln(out)
	choice := strings.ToLower(strings.TrimSpace(line))
	if choice == "" {
		return model.ModeMin
	}
	if m, ok := model.ParseMode(choice); ok {
		return m
	}
	return model.ModeMin
}
