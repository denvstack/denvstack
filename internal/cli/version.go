package cli

import (
	"strconv"
	"strings"
)

// parseVersion parses MAJOR[.MINOR[.PATCH]][-pre][+build] the way auth-api
// does for its published minimum client version (pre-release and build are
// ignored).
func parseVersion(s string) ([3]int, bool) {
	var v [3]int
	s = strings.TrimPrefix(strings.TrimSpace(s), "v")
	if i := strings.IndexAny(s, "-+"); i >= 0 {
		s = s[:i]
	}
	parts := strings.Split(s, ".")
	if s == "" || len(parts) > 3 {
		return v, false
	}
	for i, p := range parts {
		n, err := strconv.Atoi(p)
		if err != nil || n < 0 || p == "" {
			return v, false
		}
		v[i] = n
	}
	return v, true
}

// versionBelow reports whether have is lower than want. It answers false when
// either does not parse: the face enforces the minimum at /device/code anyway.
func versionBelow(have, want string) bool {
	h, ok1 := parseVersion(have)
	w, ok2 := parseVersion(want)
	if !ok1 || !ok2 {
		return false
	}
	for i := 0; i < 3; i++ {
		if h[i] != w[i] {
			return h[i] < w[i]
		}
	}
	return false
}
