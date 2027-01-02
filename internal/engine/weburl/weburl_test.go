package weburl

import "testing"

// An IPv6 address has brackets with and without a port, and the port stands
// only when it is not the one of HTTPS.
func TestHostAndPort(t *testing.T) {
	for _, tt := range []struct {
		host string
		port int
		want string
	}{
		{"h.example", 443, "h.example"},
		{"h.example", 80, "h.example:80"},
		{"h.example", 8443, "h.example:8443"},
		{"192.0.2.1", 443, "192.0.2.1"},
		{"192.0.2.1", 8443, "192.0.2.1:8443"},
		{"2001:db8::1", 443, "[2001:db8::1]"},
		{"2001:db8::1", 80, "[2001:db8::1]:80"},
		{"2001:db8::1", 8443, "[2001:db8::1]:8443"},
	} {
		if got := HostPort(tt.host, tt.port); got != tt.want {
			t.Errorf("HostPort(%s, %d) = %s, want %s", tt.host, tt.port, got, tt.want)
		}
	}
	if got := Host("fe80::1%en0"); got != "[fe80::1]" {
		t.Errorf("Host of an address with a zone = %s, want [fe80::1]", got)
	}
}
