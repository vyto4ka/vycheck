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

// SelectModeInteractive prompts on TTY when mode was not passed via CLI; returns ModeMin without TTY.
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

	if lang == i18n.EN {
		_, _ = fmt.Fprintln(out, "vycheck - Server Network & Hardware Diagnostic")
		_, _ = fmt.Fprintln(out, "Select mode:")
		_, _ = fmt.Fprintln(out, "  [1] min  - Google Geo DB, GeoIP consensus, services, DNS v4/v6, ASN snapshot (~6s) [default]")
		_, _ = fmt.Fprintln(out, "  [2] med  - Full network: deep IP risk + DNSBL, BBR/UDP audit, EU+RU MTR & speedtest (~45s)")
		_, _ = fmt.Fprintln(out, "  [3] full - Everything above + CPU (% core & steal%), AEAD crypto, RAM & zero-trace disk (~85s)")
		_, _ = fmt.Fprint(out, "Choice [1-3, Enter=1]: ")
	} else {
		_, _ = fmt.Fprintln(out, "vycheck - сетевая и аппаратная диагностика сервера")
		_, _ = fmt.Fprintln(out, "Выберите режим проверки:")
		_, _ = fmt.Fprintln(out, "  [1] min  - БД Google, базы GeoIP, доступность сервисов, DNS v4/v6, срез ASN (~6 сек) [по умолчанию]")
		_, _ = fmt.Fprintln(out, "  [2] med  - Вся сеть: риск-базы + DNSBL, аудит BBR/UDP, полные трассы и скорость РФ + ЕС (~45 сек)")
		_, _ = fmt.Fprintln(out, "  [3] full - Всё выше + тест железа: % выделенного CPU, steal%, криптотест AEAD, RAM и диск (~85 сек)")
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
