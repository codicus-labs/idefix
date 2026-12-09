package config

import "testing"

func TestSplitAuthority(t *testing.T) {
	for _, tc := range []struct {
		in, host, port string
	}{
		{"idefix", "idefix", ""},
		{"idefix:8080", "idefix", "8080"},
		{"Idp.Example-1_x~y:443", "Idp.Example-1_x~y", "443"},
		{"127.0.0.1:4398", "127.0.0.1", "4398"},
		{"[::1]", "::1", ""},
		{"[::1]:8080", "::1", "8080"},
		{"[2001:DB8::1]:0443", "2001:DB8::1", "0443"},
		{"idefix:65535", "idefix", "65535"},
		// IPv4-mapped IPv6 is IPv6 syntax; only dotted IPv4 must not be
		// bracketed.
		{"[::ffff:127.0.0.1]:8080", "::ffff:127.0.0.1", "8080"},
		{"[::FFFF:7f00:1]", "::FFFF:7f00:1", ""},
	} {
		host, port, ok := SplitAuthority(tc.in)
		if !ok || host != tc.host || port != tc.port {
			t.Errorf("%q: got %q %q %v, want %q %q", tc.in, host, port, ok, tc.host, tc.port)
		}
	}
	for _, in := range []string{
		"", ":8080", "user@idefix:8080", "user:pw@idefix", "ide fix", "idefix/evil", "idefix?x", "idefix#x",
		"idefix:", "idefix:port", "idefix:99999", "idefix:0", "idefix:+80", "idefix:-1", "idefix:8080:1",
		"[::1", "[::1]x", "[::1]:", "[zz::1]:80", "[127.0.0.1]:80", "[127.0.0.1]", "[fe80::1%eth0]:80", "[::ffff:127.0.0.1%eth0]",
		"[fe80::1%25eth0]:80", `idefix\x`, "ide%41fix", "idefix\n", "\"idefix\"", "host]", "ho]st:80", "hö.test",
	} {
		if host, port, ok := SplitAuthority(in); ok {
			t.Errorf("%q: accepted as %q %q", in, host, port)
		}
	}
}
