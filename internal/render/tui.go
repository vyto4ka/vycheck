package render

import (
	"strings"
	"unicode/utf8"
)

const (
	// BoxWidth is the total visible width of every TUI frame (fits comfortably inside 80-col terminals).
	BoxWidth   = 76
	innerWidth = BoxWidth - 4 // "│ " + 72 visible runes + " │"
)

// stripANSI removes CSI escape sequences so visible rune width can be measured accurately.
func stripANSI(s string) string {
	if !strings.Contains(s, "\x1b") {
		return s
	}
	var sb strings.Builder
	sb.Grow(len(s))
	inEsc := false
	for i := 0; i < len(s); i++ {
		if !inEsc {
			if s[i] == '\x1b' && i+1 < len(s) && s[i+1] == '[' {
				inEsc = true
				i++
				continue
			}
			sb.WriteByte(s[i])
			continue
		}
		if (s[i] >= 'a' && s[i] <= 'z') || (s[i] >= 'A' && s[i] <= 'Z') {
			inEsc = false
		}
	}
	return sb.String()
}

// visLen returns the number of visible terminal columns (runes excluding ANSI escape codes).
func visLen(s string) int {
	return utf8.RuneCountInString(stripANSI(s))
}

// padRight pads s with trailing spaces so its visible rune width equals width.
func padRight(s string, width int) string {
	vl := visLen(s)
	if vl >= width {
		return s
	}
	return s + strings.Repeat(" ", width-vl)
}

// padLeft pads s with leading spaces so its visible rune width equals width.
func padLeft(s string, width int) string {
	vl := visLen(s)
	if vl >= width {
		return s
	}
	return strings.Repeat(" ", width-vl) + s
}

// truncVis truncates a plain (uncolored) string to at most maxRunes visible runes.
func truncVis(s string, maxRunes int) string {
	if maxRunes <= 0 {
		return ""
	}
	runes := []rune(s)
	if len(runes) <= maxRunes {
		return s
	}
	if maxRunes == 1 {
		return "…"
	}
	return string(runes[:maxRunes-1]) + "…"
}

// cellLeft truncates plain text to width and right-pads it to width.
func cellLeft(plain string, width int) string {
	return padRight(truncVis(plain, width), width)
}

// cellRight truncates plain text to width and left-pads it to width.
func cellRight(plain string, width int) string {
	return padLeft(truncVis(plain, width), width)
}

// wrapVis word-wraps plain text into lines of at most maxRunes runes.
func wrapVis(s string, maxRunes int) []string {
	s = strings.TrimSpace(s)
	if s == "" || maxRunes <= 0 {
		return []string{""}
	}
	words := strings.Fields(s)
	if len(words) == 0 {
		return []string{""}
	}

	var lines []string
	var cur string
	curLen := 0

	for _, w := range words {
		wRunes := []rune(w)
		wLen := len(wRunes)

		// Hard-split a single token longer than maxRunes (e.g. a long sysctl command)
		for wLen > maxRunes {
			if curLen > 0 {
				lines = append(lines, cur)
				cur = ""
				curLen = 0
			}
			lines = append(lines, string(wRunes[:maxRunes]))
			wRunes = wRunes[maxRunes:]
			wLen = len(wRunes)
			w = string(wRunes)
		}

		if curLen == 0 {
			cur = w
			curLen = wLen
		} else if curLen+1+wLen <= maxRunes {
			cur += " " + w
			curLen += 1 + wLen
		} else {
			lines = append(lines, cur)
			cur = w
			curLen = wLen
		}
	}
	if curLen > 0 {
		lines = append(lines, cur)
	}
	return lines
}

// boxTop renders: ╭─ Title ─────────────────────╮ (total BoxWidth runes).
func boxTop(title string, pal palette) string {
	if title == "" {
		return pal.dim("╭" + strings.Repeat("─", BoxWidth-2) + "╮")
	}
	cleanTitle := truncVis(strings.TrimSpace(title), BoxWidth-6)
	tLen := utf8.RuneCountInString(cleanTitle)
	dashes := BoxWidth - 5 - tLen
	if dashes < 1 {
		dashes = 1
	}
	return pal.dim("╭─ ") + pal.boldCy(cleanTitle) + pal.dim(" "+strings.Repeat("─", dashes)+"╮")
}

// boxSub renders an internal titled divider: ├─ Subtitle ──────────────────┤ (total BoxWidth runes).
func boxSub(title string, pal palette) string {
	if title == "" {
		return pal.dim("├" + strings.Repeat("─", BoxWidth-2) + "┤")
	}
	cleanTitle := truncVis(strings.TrimSpace(title), BoxWidth-6)
	tLen := utf8.RuneCountInString(cleanTitle)
	dashes := BoxWidth - 5 - tLen
	if dashes < 1 {
		dashes = 1
	}
	return pal.dim("├─ ") + pal.bold(cleanTitle) + pal.dim(" "+strings.Repeat("─", dashes)+"┤")
}

// boxBottom renders: ╰─────────────────────────────╯ (total BoxWidth runes).
func boxBottom(pal palette) string {
	return pal.dim("╰" + strings.Repeat("─", BoxWidth-2) + "╯")
}

// boxRow wraps a single inner line (already <= innerWidth visible runes) inside │ ... │.
func boxRow(content string, pal palette) string {
	vl := visLen(content)
	if vl > innerWidth {
		// Safety net: strip ANSI and hard-truncate if a caller ever passes an overlong line
		content = truncVis(stripANSI(content), innerWidth)
		vl = visLen(content)
	}
	pad := ""
	if vl < innerWidth {
		pad = strings.Repeat(" ", innerWidth-vl)
	}
	return pal.dim("│ ") + content + pad + pal.dim(" │")
}

// boxKV formats a key-value pair with word-wrapping on the value column so nothing overflows BoxWidth.
func boxKV(key, plainVal string, valStyle func(string) string, keyWidth int, pal palette) []string {
	valWidth := innerWidth - keyWidth - 1
	if valWidth < 10 {
		valWidth = 10
	}
	wrapped := wrapVis(plainVal, valWidth)
	out := make([]string, 0, len(wrapped))
	for i, line := range wrapped {
		kCell := strings.Repeat(" ", keyWidth)
		if i == 0 {
			kCell = pal.dim(cellLeft(key, keyWidth))
		}
		styled := line
		if valStyle != nil {
			styled = valStyle(line)
		}
		out = append(out, boxRow(kCell+" "+styled, pal))
	}
	return out
}
