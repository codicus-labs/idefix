package config

import (
	"net/netip"
	"strconv"
	"strings"
)

// SplitAuthority checks the authority of a URL or a Host header and splits
// it into host and port. The host is a name of ASCII letters, digits and
// -._~ (an IDN only in its xn-- form) or a bracketed IPv6 address without
// a zone, IPv4-mapped ones included; IPv4 addresses count as names and
// must not be bracketed. The port, if any, is decimal digits from 1 to
// 65535. The host is returned without brackets.
func SplitAuthority(a string) (host, port string, ok bool) {
	var rest string
	if strings.HasPrefix(a, "[") {
		end := strings.IndexByte(a, ']')
		if end < 0 {
			return "", "", false
		}
		host, rest = a[1:end], a[end+1:]
		if ip, err := netip.ParseAddr(host); err != nil || !ip.Is6() || ip.Zone() != "" {
			return "", "", false
		}
	} else {
		host = a
		if i := strings.IndexByte(a, ':'); i >= 0 {
			host, rest = a[:i], a[i:]
		}
		if host == "" || strings.Trim(host, "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-._~") != "" {
			return "", "", false
		}
	}
	if rest == "" {
		return host, "", true
	}
	port, hasColon := strings.CutPrefix(rest, ":")
	if !hasColon || !validPort(port) {
		return "", "", false
	}
	return host, port, true
}

func validPort(p string) bool {
	if p == "" || strings.Trim(p, "0123456789") != "" {
		return false
	}
	n, err := strconv.Atoi(p)
	return err == nil && n >= 1 && n <= 65535
}
