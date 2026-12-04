package jsonx

import (
	"encoding/json"
	"strconv"
	"strings"
)

// Lookup navigates a JSON document along a dot-separated path (supporting numeric array indices).
func Lookup(raw []byte, path string) any {
	if len(raw) == 0 || path == "" {
		return nil
	}
	var root any
	if err := json.Unmarshal(raw, &root); err != nil {
		return nil
	}
	cur := root
	for _, seg := range strings.Split(path, ".") {
		if cur == nil {
			return nil
		}
		switch node := cur.(type) {
		case map[string]any:
			cur = node[seg]
		case []any:
			idx, err := strconv.Atoi(seg)
			if err != nil || idx < 0 || idx >= len(node) {
				return nil
			}
			cur = node[idx]
		default:
			return nil
		}
	}
	return cur
}

// String extracts a trimmed string at path.
func String(raw []byte, path string) string {
	v := Lookup(raw, path)
	switch val := v.(type) {
	case string:
		return strings.TrimSpace(val)
	case float64:
		return strconv.FormatFloat(val, 'f', -1, 64)
	case bool:
		if val {
			return "true"
		}
		return "false"
	default:
		return ""
	}
}

// Int extracts an integer at path, returning fallback when missing or non-numeric.
func Int(raw []byte, path string, fallback int) int {
	v := Lookup(raw, path)
	switch val := v.(type) {
	case float64:
		return int(val)
	case string:
		n, err := strconv.Atoi(strings.TrimSpace(val))
		if err == nil {
			return n
		}
	}
	return fallback
}

// Bool extracts a boolean at path.
func Bool(raw []byte, path string) bool {
	v := Lookup(raw, path)
	switch val := v.(type) {
	case bool:
		return val
	case string:
		s := strings.ToLower(strings.TrimSpace(val))
		return s == "true" || s == "yes" || s == "1"
	case float64:
		return val != 0
	default:
		return false
	}
}
