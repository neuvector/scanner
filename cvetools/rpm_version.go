package cvetools

import (
	"strconv"
	"strings"

	"github.com/neuvector/neuvector/share/utils"
)

// compareRPMVersion compares two [epoch:]version-release strings with RPM
// ordering. The Debian ordering in utils.Version disagrees with RPM when a
// digit segment meets a letter segment, e.g. Hummingbird rebuild releases:
// RPM orders 1.1.hum1 after 1.hum1, Debian orders it before.
// Min/Max sentinel versions keep the utils.Version ordering.
func compareRPMVersion(a, b utils.Version) int {
	if a == utils.MinVersion || a == utils.MaxVersion || b == utils.MinVersion || b == utils.MaxVersion {
		return a.Compare(b)
	}
	return compareRPMEVR(a.String(), b.String())
}

// compareRPMEVR compares two [epoch:]version-release strings with RPM ordering.
func compareRPMEVR(a, b string) int {
	ea, va, ra := splitEVR(a)
	eb, vb, rb := splitEVR(b)
	if ea != eb {
		if ea > eb {
			return 1
		}
		return -1
	}
	if c := rpmVerCmp(va, vb); c != 0 {
		return c
	}
	return rpmVerCmp(ra, rb)
}

func splitEVR(s string) (int, string, string) {
	epoch := 0
	if i := strings.Index(s, ":"); i > 0 {
		if e, err := strconv.Atoi(s[:i]); err == nil {
			epoch = e
			s = s[i+1:]
		}
	}
	if i := strings.LastIndex(s, "-"); i >= 0 {
		return epoch, s[:i], s[i+1:]
	}
	return epoch, s, ""
}

func isDigit(c byte) bool { return c >= '0' && c <= '9' }
func isAlpha(c byte) bool { return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') }

// isRPMSeparator matches what rpmvercmp skips: anything but ASCII alnum, ~ and ^.
func isRPMSeparator(r rune) bool {
	if r == '~' || r == '^' {
		return false
	}
	return r >= 128 || (!isDigit(byte(r)) && !isAlpha(byte(r)))
}

// rpmVerCmp is a port of rpmvercmp() from rpm's lib/rpmvercmp.c.
func rpmVerCmp(a, b string) int {
	if a == b {
		return 0
	}
	for {
		a = strings.TrimLeftFunc(a, isRPMSeparator)
		b = strings.TrimLeftFunc(b, isRPMSeparator)

		// Tilde sorts before everything, even the end of the string.
		if strings.HasPrefix(a, "~") || strings.HasPrefix(b, "~") {
			if !strings.HasPrefix(a, "~") {
				return 1
			}
			if !strings.HasPrefix(b, "~") {
				return -1
			}
			a, b = a[1:], b[1:]
			continue
		}
		// Caret sorts after the end of the string but before anything else.
		if strings.HasPrefix(a, "^") || strings.HasPrefix(b, "^") {
			if a == "" {
				return -1
			}
			if b == "" {
				return 1
			}
			if !strings.HasPrefix(a, "^") {
				return 1
			}
			if !strings.HasPrefix(b, "^") {
				return -1
			}
			a, b = a[1:], b[1:]
			continue
		}
		if a == "" || b == "" {
			break
		}

		isNum := isDigit(a[0])
		class := isAlpha
		if isNum {
			class = isDigit
		}
		i, j := 0, 0
		for i < len(a) && class(a[i]) {
			i++
		}
		for j < len(b) && class(b[j]) {
			j++
		}
		segA, segB := a[:i], b[:j]
		a, b = a[i:], b[j:]

		// Segments of different types: the numeric one is newer.
		if segB == "" {
			if isNum {
				return 1
			}
			return -1
		}
		if isNum {
			segA = strings.TrimLeft(segA, "0")
			segB = strings.TrimLeft(segB, "0")
			if len(segA) != len(segB) {
				if len(segA) > len(segB) {
					return 1
				}
				return -1
			}
		}
		if c := strings.Compare(segA, segB); c != 0 {
			return c
		}
	}
	if a == "" && b == "" {
		return 0
	}
	if a == "" {
		return -1
	}
	return 1
}
