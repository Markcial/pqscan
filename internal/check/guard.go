package check

import (
	"context"
	"fmt"
	"net"
	"time"
)

// Screen decides whether a dial is allowed.
// When allowPrivate is false, only port 443 (TLS) or 22 (SSH) is allowed,
// and every resolved address must be a public unicast address.
// The returned IP is the one a caller should connect to, so a later DNS
// answer cannot move the dial onto a private address.
// When allowPrivate is true, Screen returns a nil IP and the caller dials
// the original name. That mode is for a local example server.
func Screen(ctx context.Context, host string, port int, kind Kind, allowPrivate bool) (net.IP, error) {
	if port < 1 || port > 65535 {
		return nil, fmt.Errorf("invalid port")
	}
	if !allowPrivate {
		want := 443
		if kind == KindSSH {
			want = 22
		}
		if port != want {
			return nil, fmt.Errorf("port %d is blocked; this demo dials port 443 for TLS and port 22 for SSH", port)
		}
	}
	ips, err := resolve(ctx, host)
	if err != nil {
		return nil, err
	}
	if allowPrivate {
		return nil, nil
	}
	for _, ip := range ips {
		if blocked(ip) {
			return nil, fmt.Errorf("%s resolves to %s, which is not a public address", host, ip)
		}
	}
	// Prefer IPv4 when the name has both. A missing IPv6 route should not
	// fail a check that could have used an IPv4 address.
	for _, ip := range ips {
		if ip.To4() != nil {
			return ip, nil
		}
	}
	return ips[0], nil
}

func resolve(ctx context.Context, host string) ([]net.IP, error) {
	if ip := net.ParseIP(host); ip != nil {
		return []net.IP{ip}, nil
	}
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	addrs, err := net.DefaultResolver.LookupIPAddr(ctx, host)
	if err != nil {
		return nil, fmt.Errorf("could not resolve %s", host)
	}
	var ips []net.IP
	for _, a := range addrs {
		if a.IP != nil {
			ips = append(ips, a.IP)
		}
	}
	if len(ips) == 0 {
		return nil, fmt.Errorf("could not resolve %s", host)
	}
	return ips, nil
}

func blocked(ip net.IP) bool {
	if ip == nil {
		return true
	}
	if ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() ||
		ip.IsUnspecified() || ip.IsMulticast() || ip.IsInterfaceLocalMulticast() {
		return true
	}
	if v4 := ip.To4(); v4 != nil {
		// 0.0.0.0/8 and 255.255.255.255. IsUnspecified only matches 0.0.0.0 itself.
		if v4[0] == 0 || v4[0] == 255 {
			return true
		}
	}
	return false
}
