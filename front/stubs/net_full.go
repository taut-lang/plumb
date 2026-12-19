package net

import (
	"context"
	"errors"
	"io"
	"net/netip"
	"os"
	"strconv"
	"sync"
	"syscall"
	"time"
)

const (
	IPv4len = 4
	IPv6len = 16
)

type Flags uint
const (
	FlagUp Flags = 1 << iota
	FlagBroadcast
	FlagLoopback
	FlagPointToPoint
	FlagMulticast
	FlagRunning
)

func (f Flags) String() string {
	s := ""
	if f&FlagUp != 0 { s = appendFlagName(s, "up") }
	if f&FlagBroadcast != 0 { s = appendFlagName(s, "broadcast") }
	if f&FlagLoopback != 0 { s = appendFlagName(s, "loopback") }
	if f&FlagPointToPoint != 0 { s = appendFlagName(s, "pointtopoint") }
	if f&FlagMulticast != 0 { s = appendFlagName(s, "multicast") }
	if f&FlagRunning != 0 { s = appendFlagName(s, "running") }
	if s == "" { return "0" }
	return s
}
func appendFlagName(cur, name string) string {
	if cur == "" { return name }
	return cur + "|" + name
}

var (
	IPv4bcast     = IPv4(255, 255, 255, 255)
	IPv4allsys    = IPv4(224, 0, 0, 1)
	IPv4allrouter = IPv4(224, 0, 0, 2)
	IPv4zero      = IPv4(0, 0, 0, 0)
	IPv6zero                   = IP{0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0}
	IPv6unspecified            = IP{0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0}
	IPv6loopback               = IP{0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1}
	IPv6interfacelocalallnodes = IP{0xff, 0x01, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x01}
	IPv6linklocalallnodes      = IP{0xff, 0x02, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x01}
	IPv6linklocalallrouters    = IP{0xff, 0x02, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x02}
	ErrClosed           = errors.New("use of closed network connection")
	ErrWriteToConnected = errors.New("use of WriteTo with pre-connected connection")
	DefaultResolver     = &Resolver{}
)

type Addr interface {
	Network() string
	String() string
}

type Error interface {
	error
	Timeout() bool
	Temporary() bool
}

type Conn interface {
	Read(b []byte) (n int, err error)
	Write(b []byte) (n int, err error)
	Close() error
	LocalAddr() Addr
	RemoteAddr() Addr
	SetDeadline(t time.Time) error
	SetReadDeadline(t time.Time) error
	SetWriteDeadline(t time.Time) error
}

type PacketConn interface {
	ReadFrom(p []byte) (n int, addr Addr, err error)
	WriteTo(p []byte, addr Addr) (n int, err error)
	Close() error
	LocalAddr() Addr
	SetDeadline(t time.Time) error
	SetReadDeadline(t time.Time) error
	SetWriteDeadline(t time.Time) error
}

type Listener interface {
	Accept() (Conn, error)
	Close() error
	Addr() Addr
}

type OpError struct {
	Op string
	Net string
	Source Addr
	Addr Addr
	Err error
}
func (e *OpError) Unwrap() error { if e == nil { return nil }; return e.Err }
func (e *OpError) Error() string {
	if e == nil { return "<nil>" }
	s := e.Op
	if e.Net != "" { s += " " + e.Net }
	if e.Source != nil { s += " " + e.Source.String() }
	if e.Addr != nil { if e.Source != nil { s += "->" } else { s += " " }; s += e.Addr.String() }
	if e.Err != nil { s += ": " + e.Err.Error() }
	return s
}
func (e *OpError) Timeout() bool {
	if e == nil || e.Err == nil { return false }
	if t, ok := e.Err.(interface{ Timeout() bool }); ok { return t.Timeout() }
	return false
}
func (e *OpError) Temporary() bool {
	if e == nil || e.Err == nil { return false }
	if t, ok := e.Err.(interface{ Temporary() bool }); ok { return t.Temporary() }
	return false
}

type DNSError struct {
	UnwrapErr error
	Err string
	Name string
	Server string
	IsTimeout bool
	IsTemporary bool
	IsNotFound bool
}
func (e *DNSError) Unwrap() error { if e == nil { return nil }; return e.UnwrapErr }
func (e *DNSError) Error() string {
	if e == nil { return "<nil>" }
	s := "lookup " + e.Name
	if e.Server != "" { s += " on " + e.Server }
	s += ": " + e.Err
	return s
}
func (e *DNSError) Timeout() bool { return e != nil && e.IsTimeout }
func (e *DNSError) Temporary() bool { return e != nil && (e.IsTimeout || e.IsTemporary) }

type DNSConfigError struct { Err error }
func (e *DNSConfigError) Unwrap() error { return e.Err }
func (e *DNSConfigError) Error() string { return "error reading DNS config: " + e.Err.Error() }
func (e *DNSConfigError) Timeout() bool { return false }
func (e *DNSConfigError) Temporary() bool { return false }

type AddrError struct { Err string; Addr string }
func (e *AddrError) Error() string {
	if e == nil { return "<nil>" }
	s := e.Err
	if e.Addr != "" { s = "address " + e.Addr + ": " + s }
	return s
}
func (e *AddrError) Timeout() bool { return false }
func (e *AddrError) Temporary() bool { return false }

type ParseError struct { Type string; Text string }
func (e *ParseError) Error() string { return "invalid " + e.Type + ": " + e.Text }
func (e *ParseError) Timeout() bool { return false }
func (e *ParseError) Temporary() bool { return false }

type InvalidAddrError string
func (e InvalidAddrError) Error() string { return string(e) }
func (e InvalidAddrError) Timeout() bool { return false }
func (e InvalidAddrError) Temporary() bool { return false }

type UnknownNetworkError string
func (e UnknownNetworkError) Error() string { return "unknown network " + string(e) }
func (e UnknownNetworkError) Timeout() bool { return false }
func (e UnknownNetworkError) Temporary() bool { return false }

type IP []byte
type IPMask []byte
type IPNet struct { IP IP; Mask IPMask }
type HardwareAddr []byte

var v4InV6Prefix = []byte{0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff}

func IPv4(a, b, c, d byte) IP {
	p := make(IP, IPv6len)
	copy(p, v4InV6Prefix)
	p[12], p[13], p[14], p[15] = a, b, c, d
	return p
}

func IPv4Mask(a, b, c, d byte) IPMask {
	p := make(IPMask, IPv4len)
	p[0], p[1], p[2], p[3] = a, b, c, d
	return p
}

func CIDRMask(ones, bits int) IPMask {
	if bits != 8*IPv4len && bits != 8*IPv6len { return nil }
	if ones < 0 || ones > bits { return nil }
	l := bits / 8
	m := make(IPMask, l)
	n := uint(ones)
	for i := 0; i < l; i++ {
		if n >= 8 {
			m[i] = 0xff
			n -= 8
			continue
		}
		m[i] = ^byte(0xff >> n)
		n = 0
	}
	return m
}

func (m IPMask) Size() (ones, bits int) {
	on := 0
	for i := 0; i < len(m); i++ {
		b := m[i]
		if b == 0xff { on += 8; continue }
		for (b & 0x80) != 0 { on++; b <<= 1 }
		if b != 0 { return 0, 0 }
		for j := i + 1; j < len(m); j++ { if m[j] != 0 { return 0, 0 } }
		break
	}
	return on, len(m) * 8
}

func (m IPMask) String() string {
	if len(m) == 0 { return "<nil>" }
	const hex = "0123456789abcdef"
	buf := make([]byte, len(m)*2)
	for i, b := range m {
		buf[i*2] = hex[b>>4]
		buf[i*2+1] = hex[b&0xf]
	}
	return string(buf)
}

func isZeros(p IP) bool {
	for i := 0; i < len(p); i++ { if p[i] != 0 { return false } }
	return true
}

func (ip IP) To4() IP {
	if len(ip) == IPv4len { return ip }
	if len(ip) == IPv6len && isZeros(ip[0:10]) && ip[10] == 0xff && ip[11] == 0xff {
		return ip[12:16]
	}
	return nil
}

func (ip IP) To16() IP {
	if len(ip) == IPv4len { return IPv4(ip[0], ip[1], ip[2], ip[3]) }
	if len(ip) == IPv6len { return ip }
	return nil
}

func (ip IP) DefaultMask() IPMask {
	ip = ip.To4()
	if ip == nil { return nil }
	switch {
	case ip[0] < 0x80: return IPv4Mask(255, 0, 0, 0)
	case ip[0] < 0xC0: return IPv4Mask(255, 255, 0, 0)
	default: return IPv4Mask(255, 255, 255, 0)
	}
}

func (ip IP) Mask(mask IPMask) IP {
	if len(mask) == IPv6len && len(ip) == IPv4len && isZeros(mask[:10]) && mask[10] == 0xff && mask[11] == 0xff {
		mask = mask[12:]
	}
	if len(mask) == IPv4len && len(ip) == IPv6len && isZeros(ip[:10]) && ip[10] == 0xff && ip[11] == 0xff {
		ip = ip[12:]
	}
	n := len(ip)
	if n != len(mask) { return nil }
	out := make(IP, n)
	for i := 0; i < n; i++ { out[i] = ip[i] & mask[i] }
	return out
}

func (ip IP) String() string {
	if len(ip) == 0 { return "<nil>" }
	if p4 := ip.To4(); p4 != nil {
		a := netip.AddrFrom4([4]byte{p4[0], p4[1], p4[2], p4[3]})
		return a.String()
	}
	if len(ip) == IPv6len {
		var b [16]byte
		copy(b[:], ip)
		return netip.AddrFrom16(b).String()
	}
	return "?" + IPMask(ip).String()
}

func (ip IP) Equal(x IP) bool {
	if len(ip) == len(x) {
		for i := range ip { if ip[i] != x[i] { return false } }
		return true
	}
	if len(ip) == IPv4len && len(x) == IPv6len {
		x4 := x.To4()
		return x4 != nil && ip[0] == x4[0] && ip[1] == x4[1] && ip[2] == x4[2] && ip[3] == x4[3]
	}
	if len(ip) == IPv6len && len(x) == IPv4len {
		p4 := ip.To4()
		return p4 != nil && p4[0] == x[0] && p4[1] == x[1] && p4[2] == x[2] && p4[3] == x[3]
	}
	return false
}

func (ip IP) IsLoopback() bool {
	if ip4 := ip.To4(); ip4 != nil { return ip4[0] == 127 }
	return ip.Equal(IPv6loopback)
}
func (ip IP) IsUnspecified() bool { return ip.Equal(IPv4zero) || ip.Equal(IPv6unspecified) }
func (ip IP) IsMulticast() bool {
	if ip4 := ip.To4(); ip4 != nil { return ip4[0]&0xf0 == 0xe0 }
	return len(ip) == IPv6len && ip[0] == 0xff
}
func (ip IP) IsInterfaceLocalMulticast() bool { return len(ip) == IPv6len && ip[0] == 0xff && ip[1]&0x0f == 0x01 }
func (ip IP) IsLinkLocalMulticast() bool {
	if ip4 := ip.To4(); ip4 != nil { return ip4[0] == 224 && ip4[1] == 0 && ip4[2] == 0 }
	return len(ip) == IPv6len && ip[0] == 0xff && ip[1]&0x0f == 0x02
}
func (ip IP) IsLinkLocalUnicast() bool {
	if ip4 := ip.To4(); ip4 != nil { return ip4[0] == 169 && ip4[1] == 254 }
	return len(ip) == IPv6len && ip[0] == 0xfe && ip[1]&0xc0 == 0x80
}
func (ip IP) IsPrivate() bool {
	if ip4 := ip.To4(); ip4 != nil {
		return ip4[0] == 10 || (ip4[0] == 172 && ip4[1]&0xf0 == 16) || (ip4[0] == 192 && ip4[1] == 168)
	}
	return len(ip) == IPv6len && ip[0]&0xfe == 0xfc
}
func (ip IP) IsGlobalUnicast() bool {
	return (len(ip) == IPv4len || len(ip) == IPv6len) && !ip.Equal(IPv4bcast) && !ip.IsUnspecified() && !ip.IsLoopback() && !ip.IsMulticast() && !ip.IsLinkLocalUnicast()
}
func (ip IP) MarshalText() ([]byte, error) {
	if len(ip) == 0 { return []byte(""), nil }
	if len(ip) != IPv4len && len(ip) != IPv6len { return nil, &AddrError{Err: "invalid IP address", Addr: IPMask(ip).String()} }
	return []byte(ip.String()), nil
}
func (ip *IP) UnmarshalText(text []byte) error {
	if len(text) == 0 { *ip = nil; return nil }
	s := string(text)
	x := ParseIP(s)
	if x == nil { return &ParseError{Type: "IP address", Text: s} }
	*ip = x
	return nil
}
func (ip IP) AppendText(b []byte) ([]byte, error) {
	t, err := ip.MarshalText()
	if err != nil { return nil, err }
	return append(b, t...), nil
}

func ParseIP(s string) IP {
	a, err := netip.ParseAddr(s)
	if err != nil || a.Zone() != "" { return nil }
	if a.Is4() {
		b := a.As4()
		return IPv4(b[0], b[1], b[2], b[3])
	}
	b := a.As16()
	out := make(IP, IPv6len)
	copy(out, b[:])
	return out
}

func (n *IPNet) Contains(ip IP) bool {
	if n == nil { return false }
	nn, m := n.IP, n.Mask
	if x := nn.To4(); x != nil { nn = x }
	if x := ip.To4(); x != nil { ip = x }
	if len(m) == IPv6len && len(nn) == IPv4len && isZeros(m[:10]) && m[10] == 0xff && m[11] == 0xff { m = m[12:] }
	if len(nn) != len(ip) || len(nn) != len(m) { return false }
	for i := 0; i < len(nn); i++ {
		if nn[i]&m[i] != ip[i]&m[i] { return false }
	}
	return true
}
func (n *IPNet) Network() string { return "ip+net" }
func (n *IPNet) String() string {
	if n == nil { return "<nil>" }
	ones, bits := n.Mask.Size()
	if bits == 0 { return n.IP.String() + "/" + n.Mask.String() }
	return n.IP.String() + "/" + strconv.Itoa(ones)
}

func ParseCIDR(s string) (IP, *IPNet, error) {
	slash := -1
	for i := 0; i < len(s); i++ { if s[i] == '/' { slash = i; break } }
	if slash < 0 { return nil, nil, &ParseError{Type: "CIDR address", Text: s} }
	addr, mask := s[:slash], s[slash+1:]
	ip := ParseIP(addr)
	if ip == nil { return nil, nil, &ParseError{Type: "CIDR address", Text: s} }
	bits := IPv6len * 8
	hasColon := false
	for i := 0; i < len(addr); i++ { if addr[i] == ':' { hasColon = true; break } }
	if !hasColon { bits = IPv4len * 8 }
	n, err := strconv.Atoi(mask)
	if err != nil || n < 0 || n > bits { return nil, nil, &ParseError{Type: "CIDR address", Text: s} }
	m := CIDRMask(n, bits)
	return ip, &IPNet{IP: ip.Mask(m), Mask: m}, nil
}

func ParseMAC(s string) (HardwareAddr, error) {
	if len(s) < 14 { return nil, &AddrError{Err: "invalid MAC address", Addr: s} }
	var out HardwareAddr
	if len(s) >= 5 && s[4] == '.' {
		if (len(s)+1)%5 != 0 { return nil, &AddrError{Err: "invalid MAC address", Addr: s} }
		n := (len(s) + 1) / 5
		if n != 3 && n != 4 && n != 10 { return nil, &AddrError{Err: "invalid MAC address", Addr: s} }
		for i := 0; i < len(s); {
			v1, err1 := strconv.ParseUint(s[i:i+2], 16, 8)
			v2, err2 := strconv.ParseUint(s[i+2:i+4], 16, 8)
			if err1 != nil || err2 != nil { return nil, &AddrError{Err: "invalid MAC address", Addr: s} }
			out = append(out, byte(v1), byte(v2))
			i += 4
			if i < len(s) {
				if s[i] != '.' { return nil, &AddrError{Err: "invalid MAC address", Addr: s} }
				i++
			}
		}
		return out, nil
	}
	sep := byte(0)
	if len(s) >= 3 && (s[2] == ':' || s[2] == '-') { sep = s[2] }
	if sep != 0 {
		for i := 0; i < len(s); {
			if i+2 > len(s) { return nil, &AddrError{Err: "invalid MAC address", Addr: s} }
			v, err := strconv.ParseUint(s[i:i+2], 16, 8)
			if err != nil { return nil, &AddrError{Err: "invalid MAC address", Addr: s} }
			out = append(out, byte(v))
			i += 2
			if i < len(s) {
				if s[i] != sep { return nil, &AddrError{Err: "invalid MAC address", Addr: s} }
				i++
			}
		}
		return out, nil
	}
	return nil, &AddrError{Err: "invalid MAC address", Addr: s}
}
func (a HardwareAddr) String() string {
	if len(a) == 0 { return "" }
	const hex = "0123456789abcdef"
	buf := make([]byte, len(a)*3-1)
	for i, b := range a {
		if i > 0 { buf[i*3-1] = ':' }
		buf[i*3] = hex[b>>4]
		buf[i*3+1] = hex[b&0xf]
	}
	return string(buf)
}

func JoinHostPort(host, port string) string {
	for i := 0; i < len(host); i++ {
		if host[i] == ':' { return "[" + host + "]:" + port }
	}
	return host + ":" + port
}

func SplitHostPort(hostport string) (host, port string, err error) {
	i := -1
	for k := len(hostport) - 1; k >= 0; k-- { if hostport[k] == ':' { i = k; break } }
	if i < 0 { return "", "", &AddrError{Err: "missing port in address", Addr: hostport} }
	var j, k int
	if len(hostport) > 0 && hostport[0] == '[' {
		end := -1
		for p := 1; p < len(hostport); p++ { if hostport[p] == ']' { end = p; break } }
		if end < 0 { return "", "", &AddrError{Err: "missing ']' in address", Addr: hostport} }
		if end+1 == len(hostport) { return "", "", &AddrError{Err: "missing port in address", Addr: hostport} }
		if end+1 != i { return "", "", &AddrError{Err: "too many colons in address", Addr: hostport} }
		host = hostport[1:end]
		j, k = 1, end+1
	} else {
		host = hostport[:i]
		for p := 0; p < len(host); p++ { if host[p] == ':' { return "", "", &AddrError{Err: "too many colons in address", Addr: hostport} } }
	}
	for p := j; p < len(hostport); p++ {
		if hostport[p] == '[' { return "", "", &AddrError{Err: "unexpected '[' in address", Addr: hostport} }
	}
	for p := k; p < len(hostport); p++ {
		if hostport[p] == ']' { return "", "", &AddrError{Err: "unexpected ']' in address", Addr: hostport} }
	}
	port = hostport[i+1:]
	return host, port, nil
}

type TCPAddr struct { IP IP; Port int; Zone string }
func (a *TCPAddr) Network() string { return "tcp" }
func (a *TCPAddr) String() string {
	if a == nil { return "<nil>" }
	ip := ""
	if len(a.IP) != 0 { ip = a.IP.String() }
	if a.Zone != "" { return JoinHostPort(ip+"%"+a.Zone, strconv.Itoa(a.Port)) }
	return JoinHostPort(ip, strconv.Itoa(a.Port))
}
func (a *TCPAddr) AddrPort() netip.AddrPort {
	if a == nil { return netip.AddrPort{} }
	addr, ok := netip.AddrFromSlice(a.IP)
	if !ok { return netip.AddrPort{} }
	if a.Zone != "" { addr = addr.WithZone(a.Zone) }
	return netip.AddrPortFrom(addr, uint16(a.Port))
}
func TCPAddrFromAddrPort(addr netip.AddrPort) *TCPAddr {
	return &TCPAddr{IP: addr.Addr().AsSlice(), Zone: addr.Addr().Zone(), Port: int(addr.Port())}
}

type UDPAddr struct { IP IP; Port int; Zone string }
func (a *UDPAddr) Network() string { return "udp" }
func (a *UDPAddr) String() string {
	if a == nil { return "<nil>" }
	ip := ""
	if len(a.IP) != 0 { ip = a.IP.String() }
	if a.Zone != "" { return JoinHostPort(ip+"%"+a.Zone, strconv.Itoa(a.Port)) }
	return JoinHostPort(ip, strconv.Itoa(a.Port))
}
func (a *UDPAddr) AddrPort() netip.AddrPort {
	if a == nil { return netip.AddrPort{} }
	addr, ok := netip.AddrFromSlice(a.IP)
	if !ok { return netip.AddrPort{} }
	if a.Zone != "" { addr = addr.WithZone(a.Zone) }
	return netip.AddrPortFrom(addr, uint16(a.Port))
}
func UDPAddrFromAddrPort(addr netip.AddrPort) *UDPAddr {
	return &UDPAddr{IP: addr.Addr().AsSlice(), Zone: addr.Addr().Zone(), Port: int(addr.Port())}
}

type IPAddr struct { IP IP; Zone string }
func (a *IPAddr) Network() string { return "ip" }
func (a *IPAddr) String() string {
	if a == nil { return "<nil>" }
	ip := ""
	if len(a.IP) != 0 { ip = a.IP.String() }
	if a.Zone != "" { return ip + "%" + a.Zone }
	return ip
}

type UnixAddr struct { Name string; Net string }
func (a *UnixAddr) Network() string { if a == nil || a.Net == "" { return "unix" }; return a.Net }
func (a *UnixAddr) String() string { if a == nil { return "<nil>" }; return a.Name }

func parsePortNum(network, port string) (int, error) {
	if port == "" { return 0, nil }
	if n, err := strconv.Atoi(port); err == nil {
		if n < 0 || n > 65535 { return 0, &AddrError{Err: "invalid port", Addr: port} }
		return n, nil
	}
	return LookupPort(network, port)
}
func parseTCPAddrStr(s string) *TCPAddr {
	h, p, err := SplitHostPort(s)
	if err != nil { return &TCPAddr{IP: IPv4(127, 0, 0, 1)} }
	pn, _ := strconv.Atoi(p)
	ip := ParseIP(h)
	if ip == nil && (h == "" || h == "localhost") { ip = IPv4(127, 0, 0, 1) }
	return &TCPAddr{IP: ip, Port: pn}
}
func ResolveTCPAddr(network, address string) (*TCPAddr, error) {
	if network != "" && network != "tcp" && network != "tcp4" && network != "tcp6" {
		return nil, UnknownNetworkError(network)
	}
	h, p, err := SplitHostPort(address)
	if err != nil { return nil, err }
	pn, err := parsePortNum(network, p)
	if err != nil { return nil, err }
	var ip IP
	if h == "localhost" {
		if network == "tcp6" { ip = IPv6loopback } else { ip = IPv4(127, 0, 0, 1) }
	} else if h != "" {
		ip = ParseIP(h)
		if ip == nil { return nil, &DNSError{Err: "no such host", Name: h, IsNotFound: true} }
	}
	return &TCPAddr{IP: ip, Port: pn}, nil
}
func ResolveUDPAddr(network, address string) (*UDPAddr, error) {
	if network != "" && network != "udp" && network != "udp4" && network != "udp6" {
		return nil, UnknownNetworkError(network)
	}
	h, p, err := SplitHostPort(address)
	if err != nil { return nil, err }
	pn, err := parsePortNum(network, p)
	if err != nil { return nil, err }
	var ip IP
	if h == "localhost" { ip = IPv4(127, 0, 0, 1) } else if h != "" { ip = ParseIP(h) }
	return &UDPAddr{IP: ip, Port: pn}, nil
}
func ResolveIPAddr(network, address string) (*IPAddr, error) {
	var ip IP
	if address == "localhost" { ip = IPv4(127, 0, 0, 1) } else if address != "" { ip = ParseIP(address) }
	return &IPAddr{IP: ip}, nil
}
func ResolveUnixAddr(network, address string) (*UnixAddr, error) {
	if network != "unix" && network != "unixgram" && network != "unixpacket" {
		return nil, UnknownNetworkError(network)
	}
	return &UnixAddr{Name: address, Net: network}, nil
}

type TCPConn struct {
	fd        int
	laddr     *TCPAddr
	raddr     *TCPAddr
	closed    bool
	mu        sync.Mutex
	rdeadline time.Time
	wdeadline time.Time
}
func (c *TCPConn) Read(b []byte) (int, error) {
	if c == nil { return 0, &OpError{Op: "read", Net: "tcp", Err: ErrClosed} }
	for {
		c.mu.Lock()
		closed := c.closed
		dl := c.rdeadline
		fd := c.fd
		c.mu.Unlock()
		if closed || fd < 0 {
			return 0, &OpError{Op: "read", Net: "tcp", Err: ErrClosed}
		}
		if !dl.IsZero() && !time.Now().Before(dl) {
			return 0, &OpError{Op: "read", Net: "tcp", Err: os.ErrDeadlineExceeded}
		}
		if len(b) == 0 {
			return 0, nil
		}
		n := gantryNetRt.ReadNB(fd, b)
		if n > 0 {
			return n, nil
		}
		if n == 0 {
			return 0, io.EOF
		}
		if n == -2 {
			waitMs := 10
			if !dl.IsZero() {
				rem := time.Until(dl)
				if rem <= 0 {
					return 0, &OpError{Op: "read", Net: "tcp", Err: os.ErrDeadlineExceeded}
				}
				ms := int(rem / time.Millisecond)
				if ms < 1 { ms = 1 }
				if ms < waitMs { waitMs = ms }
			}
			pr := gantryNetRt.Poll(fd, 0, waitMs)
			if pr == -2 {
				return 0, &OpError{Op: "read", Net: "tcp", Err: ErrClosed}
			}
			continue
		}
		return 0, &OpError{Op: "read", Net: "tcp", Err: ErrClosed}
	}
}
func (c *TCPConn) Write(b []byte) (int, error) {
	if c == nil { return 0, &OpError{Op: "write", Net: "tcp", Err: ErrClosed} }
	if len(b) == 0 {
		c.mu.Lock()
		closed := c.closed
		dl := c.wdeadline
		fd := c.fd
		c.mu.Unlock()
		if closed || fd < 0 { return 0, &OpError{Op: "write", Net: "tcp", Err: ErrClosed} }
		if !dl.IsZero() && !time.Now().Before(dl) {
			return 0, &OpError{Op: "write", Net: "tcp", Err: os.ErrDeadlineExceeded}
		}
		return 0, nil
	}
	total := 0
	for total < len(b) {
		c.mu.Lock()
		closed := c.closed
		dl := c.wdeadline
		fd := c.fd
		c.mu.Unlock()
		if closed || fd < 0 {
			return total, &OpError{Op: "write", Net: "tcp", Err: ErrClosed}
		}
		if !dl.IsZero() && !time.Now().Before(dl) {
			return total, &OpError{Op: "write", Net: "tcp", Err: os.ErrDeadlineExceeded}
		}
		n := gantryNetRt.WriteNB(fd, b[total:])
		if n > 0 {
			total += n
			continue
		}
		if n == -2 {
			waitMs := 10
			if !dl.IsZero() {
				rem := time.Until(dl)
				if rem <= 0 {
					return total, &OpError{Op: "write", Net: "tcp", Err: os.ErrDeadlineExceeded}
				}
				ms := int(rem / time.Millisecond)
				if ms < 1 { ms = 1 }
				if ms < waitMs { waitMs = ms }
			}
			pr := gantryNetRt.Poll(fd, 1, waitMs)
			if pr == -2 {
				return total, &OpError{Op: "write", Net: "tcp", Err: ErrClosed}
			}
			continue
		}
		return total, &OpError{Op: "write", Net: "tcp", Err: ErrClosed}
	}
	return total, nil
}
func (c *TCPConn) Close() error {
	if c == nil { return &OpError{Op: "close", Net: "tcp", Err: ErrClosed} }
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		return &OpError{Op: "close", Net: "tcp", Err: ErrClosed}
	}
	c.closed = true
	fd := c.fd
	c.fd = -1
	c.mu.Unlock()
	if fd >= 0 {
		gantryNetRt.Close(fd)
	}
	return nil
}
func (c *TCPConn) LocalAddr() Addr { if c != nil && c.laddr != nil { return c.laddr }; return &TCPAddr{IP: IPv4(127, 0, 0, 1)} }
func (c *TCPConn) RemoteAddr() Addr { if c != nil && c.raddr != nil { return c.raddr }; return &TCPAddr{IP: IPv4(127, 0, 0, 1)} }
func (c *TCPConn) SetDeadline(t time.Time) error {
	if c == nil { return syscall.EINVAL }
	c.mu.Lock()
	if c.closed || c.fd < 0 {
		c.mu.Unlock()
		return &OpError{Op: "set", Net: "tcp", Err: ErrClosed}
	}
	c.rdeadline = t
	c.wdeadline = t
	c.mu.Unlock()
	return nil
}
func (c *TCPConn) SetReadDeadline(t time.Time) error {
	if c == nil { return syscall.EINVAL }
	c.mu.Lock()
	if c.closed || c.fd < 0 {
		c.mu.Unlock()
		return &OpError{Op: "set", Net: "tcp", Err: ErrClosed}
	}
	c.rdeadline = t
	c.mu.Unlock()
	return nil
}
func (c *TCPConn) SetWriteDeadline(t time.Time) error {
	if c == nil { return syscall.EINVAL }
	c.mu.Lock()
	if c.closed || c.fd < 0 {
		c.mu.Unlock()
		return &OpError{Op: "set", Net: "tcp", Err: ErrClosed}
	}
	c.wdeadline = t
	c.mu.Unlock()
	return nil
}
func (c *TCPConn) CloseRead() error {
	if c == nil { return syscall.EINVAL }
	c.mu.Lock()
	closed := c.closed
	fd := c.fd
	c.mu.Unlock()
	if closed || fd < 0 { return &OpError{Op: "close", Net: "tcp", Err: ErrClosed} }
	gantryNetRt.Shutdown(fd, 0)
	return nil
}
func (c *TCPConn) CloseWrite() error {
	if c == nil { return syscall.EINVAL }
	c.mu.Lock()
	closed := c.closed
	fd := c.fd
	c.mu.Unlock()
	if closed || fd < 0 { return &OpError{Op: "close", Net: "tcp", Err: ErrClosed} }
	gantryNetRt.Shutdown(fd, 1)
	return nil
}
func (c *TCPConn) SetNoDelay(noDelay bool) error { return nil }
func (c *TCPConn) SetKeepAlive(keepalive bool) error { return nil }
func (c *TCPConn) SetKeepAlivePeriod(d time.Duration) error { return nil }
func (c *TCPConn) SetKeepAliveConfig(config KeepAliveConfig) error { return nil }
func (c *TCPConn) SetLinger(sec int) error { return nil }
func (c *TCPConn) SetReadBuffer(bytes int) error {
	if c == nil { return syscall.EINVAL }
	c.mu.Lock()
	closed := c.closed
	fd := c.fd
	c.mu.Unlock()
	if closed || fd < 0 { return &OpError{Op: "set", Net: "tcp", Err: ErrClosed} }
	gantryNetRt.SetBuf(fd, 0, bytes)
	return nil
}
func (c *TCPConn) SetWriteBuffer(bytes int) error {
	if c == nil { return syscall.EINVAL }
	c.mu.Lock()
	closed := c.closed
	fd := c.fd
	c.mu.Unlock()
	if closed || fd < 0 { return &OpError{Op: "set", Net: "tcp", Err: ErrClosed} }
	gantryNetRt.SetBuf(fd, 1, bytes)
	return nil
}
func (c *TCPConn) ReadFrom(r io.Reader) (int64, error) {
	if c == nil { return 0, &OpError{Op: "readfrom", Net: "tcp", Err: ErrClosed} }
	var total int64
	buf := make([]byte, 32*1024)
	for {
		nr, er := r.Read(buf)
		if nr > 0 {
			nw, ew := c.Write(buf[:nr])
			if nw > 0 {
				total += int64(nw)
			}
			if ew != nil {
				return total, ew
			}
			if nr != nw {
				return total, io.ErrShortWrite
			}
		}
		if er != nil {
			if er == io.EOF {
				return total, nil
			}
			return total, er
		}
	}
}
func (c *TCPConn) WriteTo(w io.Writer) (int64, error) {
	if c == nil { return 0, &OpError{Op: "writeto", Net: "tcp", Err: ErrClosed} }
	var total int64
	buf := make([]byte, 32*1024)
	for {
		nr, er := c.Read(buf)
		if nr > 0 {
			nw, ew := w.Write(buf[:nr])
			if nw > 0 {
				total += int64(nw)
			}
			if ew != nil {
				return total, ew
			}
			if nr != nw {
				return total, io.ErrShortWrite
			}
		}
		if er != nil {
			if er == io.EOF {
				return total, nil
			}
			return total, er
		}
	}
}
func (c *TCPConn) File() (*os.File, error) { return nil, errors.New("not supported") }
func (c *TCPConn) SyscallConn() (syscall.RawConn, error) { return nil, syscall.EINVAL }
func (c *TCPConn) MultipathTCP() (bool, error) { return false, nil }

type TCPListener struct {
	fd       int
	addr     *TCPAddr
	closed   bool
	mu       sync.Mutex
	deadline time.Time
}
func (l *TCPListener) AcceptTCP() (*TCPConn, error) {
	if l == nil { return nil, &OpError{Op: "accept", Net: "tcp", Err: ErrClosed} }
	for {
		l.mu.Lock()
		closed := l.closed
		dl := l.deadline
		fd := l.fd
		l.mu.Unlock()
		if closed || fd < 0 {
			return nil, &OpError{Op: "accept", Net: "tcp", Err: ErrClosed}
		}
		if !dl.IsZero() && !time.Now().Before(dl) {
			return nil, &OpError{Op: "accept", Net: "tcp", Err: os.ErrDeadlineExceeded}
		}
		waitMs := 10
		if !dl.IsZero() {
			rem := time.Until(dl)
			if rem <= 0 {
				return nil, &OpError{Op: "accept", Net: "tcp", Err: os.ErrDeadlineExceeded}
			}
			ms := int(rem / time.Millisecond)
			if ms < 1 { ms = 1 }
			if ms < waitMs { waitMs = ms }
		}
		pr := gantryNetRt.Poll(fd, 0, waitMs)
		if pr == 0 {
			continue
		}
		if pr == -2 {
			return nil, &OpError{Op: "accept", Net: "tcp", Err: ErrClosed}
		}
		l.mu.Lock()
		closed = l.closed
		fd = l.fd
		l.mu.Unlock()
		if closed || fd < 0 {
			return nil, &OpError{Op: "accept", Net: "tcp", Err: ErrClosed}
		}
		cfd := gantryNetRt.Accept(fd)
		if cfd < 0 {
			return nil, &OpError{Op: "accept", Net: "tcp", Err: ErrClosed}
		}
		la := parseTCPAddrStr(gantryNetRt.AddrStr(cfd))
		return &TCPConn{fd: cfd, laddr: la, raddr: la}, nil
	}
}
func (l *TCPListener) Accept() (Conn, error) { return l.AcceptTCP() }
func (l *TCPListener) Close() error {
	if l == nil { return &OpError{Op: "close", Net: "tcp", Err: ErrClosed} }
	l.mu.Lock()
	if l.closed {
		l.mu.Unlock()
		return &OpError{Op: "close", Net: "tcp", Err: ErrClosed}
	}
	l.closed = true
	fd := l.fd
	l.fd = -1
	l.mu.Unlock()
	if fd >= 0 {
		gantryNetRt.Close(fd)
	}
	return nil
}
func (l *TCPListener) Addr() Addr { if l != nil && l.addr != nil { return l.addr }; return &TCPAddr{} }
func (l *TCPListener) SetDeadline(t time.Time) error {
	if l == nil { return syscall.EINVAL }
	l.mu.Lock()
	if l.closed || l.fd < 0 {
		l.mu.Unlock()
		return &OpError{Op: "set", Net: "tcp", Err: ErrClosed}
	}
	l.deadline = t
	l.mu.Unlock()
	return nil
}
func (l *TCPListener) File() (*os.File, error) { return nil, errors.New("not supported") }
func (l *TCPListener) SyscallConn() (syscall.RawConn, error) { return nil, syscall.EINVAL }

type pipeAddr struct{}
func (pipeAddr) Network() string { return "pipe" }
func (pipeAddr) String() string { return "pipe" }
type pipeConn struct {
	wrCh chan []byte
	wrAck chan int
	rdCh chan []byte
	rdAck chan int
	localDone chan struct{}
	remoteDone chan struct{}
	once sync.Once
}
func Pipe() (Conn, Conn) {
	cb1 := make(chan []byte)
	cb2 := make(chan []byte)
	cn1 := make(chan int)
	cn2 := make(chan int)
	d1 := make(chan struct{})
	d2 := make(chan struct{})
	c1 := &pipeConn{rdCh: cb1, rdAck: cn1, wrCh: cb2, wrAck: cn2, localDone: d1, remoteDone: d2}
	c2 := &pipeConn{rdCh: cb2, rdAck: cn2, wrCh: cb1, wrAck: cn1, localDone: d2, remoteDone: d1}
	return c1, c2
}
func (p *pipeConn) Read(b []byte) (int, error) {
	select {
	case <-p.localDone: return 0, io.ErrClosedPipe
	default:
	}
	select {
	case bw := <-p.rdCh:
		n := copy(b, bw)
		p.rdAck <- n
		return n, nil
	case <-p.localDone:
		return 0, io.ErrClosedPipe
	case <-p.remoteDone:
		return 0, io.EOF
	}
}
func (p *pipeConn) Write(b []byte) (int, error) {
	select {
	case <-p.localDone: return 0, io.ErrClosedPipe
	case <-p.remoteDone: return 0, io.ErrClosedPipe
	default:
	}
	total := 0
	for once := true; once || len(b) > 0; once = false {
		select {
		case p.wrCh <- b:
			n := <-p.wrAck
			b = b[n:]
			total += n
		case <-p.localDone:
			return total, io.ErrClosedPipe
		case <-p.remoteDone:
			return total, io.ErrClosedPipe
		}
	}
	return total, nil
}
func (p *pipeConn) Close() error { p.once.Do(func() { close(p.localDone) }); return nil }
func (p *pipeConn) LocalAddr() Addr { return pipeAddr{} }
func (p *pipeConn) RemoteAddr() Addr { return pipeAddr{} }
func (p *pipeConn) SetDeadline(t time.Time) error { return nil }
func (p *pipeConn) SetReadDeadline(t time.Time) error { return nil }
func (p *pipeConn) SetWriteDeadline(t time.Time) error { return nil }

type KeepAliveConfig struct { Enable bool; Idle time.Duration; Interval time.Duration; Count int }

type Dialer struct {
	Timeout time.Duration
	Deadline time.Time
	LocalAddr Addr
	DualStack bool
	FallbackDelay time.Duration
	KeepAlive time.Duration
	KeepAliveConfig KeepAliveConfig
	Resolver *Resolver
	Cancel <-chan struct{}
	Control func(network, address string, c any) error
	ControlContext func(ctx context.Context, network, address string, c any) error
	mptcp bool
}
func (d *Dialer) MultipathTCP() bool { return d.mptcp }
func (d *Dialer) SetMultipathTCP(use bool) { d.mptcp = use }
func (d *Dialer) Dial(network, address string) (Conn, error) { return d.DialContext(context.Background(), network, address) }
func (d *Dialer) DialContext(ctx context.Context, network, address string) (Conn, error) {
	if ctx != nil { if err := ctx.Err(); err != nil { return nil, &OpError{Op: "dial", Net: network, Err: err} } }
	return Dial(network, address)
}
func (d *Dialer) DialTCP(ctx context.Context, network string, laddr, raddr netip.AddrPort) (*TCPConn, error) {
	if ctx != nil { if err := ctx.Err(); err != nil { return nil, &OpError{Op: "dial", Net: network, Err: err} } }
	var la, ra *TCPAddr
	if laddr.IsValid() { la = TCPAddrFromAddrPort(laddr) }
	if raddr.IsValid() { ra = TCPAddrFromAddrPort(raddr) }
	return DialTCP(network, la, ra)
}
func (d *Dialer) DialUDP(ctx context.Context, network string, laddr, raddr netip.AddrPort) (*UDPConn, error) {
	if ctx != nil { if err := ctx.Err(); err != nil { return nil, &OpError{Op: "dial", Net: network, Err: err} } }
	var la, ra *UDPAddr
	if laddr.IsValid() { la = UDPAddrFromAddrPort(laddr) }
	if raddr.IsValid() { ra = UDPAddrFromAddrPort(raddr) }
	return DialUDP(network, la, ra)
}
func (d *Dialer) DialIP(ctx context.Context, network string, laddr, raddr netip.Addr) (*IPConn, error) {
	if ctx != nil { if err := ctx.Err(); err != nil { return nil, &OpError{Op: "dial", Net: network, Err: err} } }
	var la, ra *IPAddr
	if laddr.IsValid() { la = &IPAddr{IP: laddr.AsSlice(), Zone: laddr.Zone()} }
	if raddr.IsValid() { ra = &IPAddr{IP: raddr.AsSlice(), Zone: raddr.Zone()} }
	return DialIP(network, la, ra)
}
func (d *Dialer) DialUnix(ctx context.Context, network string, laddr, raddr *UnixAddr) (*UnixConn, error) {
	if ctx != nil { if err := ctx.Err(); err != nil { return nil, &OpError{Op: "dial", Net: network, Err: err} } }
	return DialUnix(network, laddr, raddr)
}

type ListenConfig struct {
	Control func(network, address string, c any) error
	KeepAlive time.Duration
	KeepAliveConfig KeepAliveConfig
	mptcp bool
}
func (lc *ListenConfig) MultipathTCP() bool { return lc.mptcp }
func (lc *ListenConfig) SetMultipathTCP(use bool) { lc.mptcp = use }
func (lc *ListenConfig) Listen(ctx context.Context, network, address string) (Listener, error) { return Listen(network, address) }
func (lc *ListenConfig) ListenPacket(ctx context.Context, network, address string) (PacketConn, error) { return ListenPacket(network, address) }

func Listen(network, address string) (Listener, error) {
	if network == "unix" || network == "unixpacket" {
		return ListenUnix(network, &UnixAddr{Name: address, Net: network})
	}
	if network != "tcp" && network != "tcp4" && network != "tcp6" {
		return nil, &OpError{Op: "listen", Net: network, Err: UnknownNetworkError(network)}
	}
	fd := gantryNetRt.Listen(address)
	if fd < 0 { return nil, &OpError{Op: "listen", Net: network, Err: errors.New("listen failed")} }
	la := parseTCPAddrStr(gantryNetRt.AddrStr(fd))
	return &TCPListener{fd: fd, addr: la}, nil
}
func ListenTCP(network string, laddr *TCPAddr) (*TCPListener, error) {
	addr := ":0"
	if laddr != nil { addr = laddr.String() }
	ln, err := Listen(network, addr)
	if err != nil { return nil, err }
	return ln.(*TCPListener), nil
}
func Dial(network, address string) (Conn, error) {
	if network == "udp" || network == "udp4" || network == "udp6" {
		ua, err := ResolveUDPAddr(network, address)
		if err != nil { return nil, err }
		return DialUDP(network, nil, ua)
	}
	if network == "unix" || network == "unixgram" || network == "unixpacket" {
		return DialUnix(network, nil, &UnixAddr{Name: address, Net: network})
	}
	if network != "tcp" && network != "tcp4" && network != "tcp6" {
		return nil, &OpError{Op: "dial", Net: network, Err: UnknownNetworkError(network)}
	}
	fd := gantryNetRt.Dial(address)
	if fd < 0 { return nil, &OpError{Op: "dial", Net: network, Err: errors.New("dial failed")} }
	la := parseTCPAddrStr(gantryNetRt.AddrStr(fd))
	ra := parseTCPAddrStr(address)
	return &TCPConn{fd: fd, laddr: la, raddr: ra}, nil
}
func DialTimeout(network, address string, timeout time.Duration) (Conn, error) {
	d := Dialer{Timeout: timeout}
	return d.Dial(network, address)
}
func DialTCP(network string, laddr, raddr *TCPAddr) (*TCPConn, error) {
	if raddr == nil { return nil, &OpError{Op: "dial", Net: network, Err: errors.New("missing address")} }
	c, err := Dial(network, raddr.String())
	if err != nil { return nil, err }
	return c.(*TCPConn), nil
}

type udpPkt struct {
	data []byte
	from *UDPAddr
}
var (
	udpMu       sync.Mutex
	udpByPort   = map[int]*UDPConn{}
	udpNextPort = 41000
)
type UDPConn struct {
	laddr     *UDPAddr
	raddr     *UDPAddr
	inbox     chan udpPkt
	done      chan struct{}
	once      sync.Once
	closed    bool
	mu        sync.Mutex
	rdeadline time.Time
}
func (c *UDPConn) recvPkt() (udpPkt, error) {
	if c == nil || c.inbox == nil { return udpPkt{}, syscall.EINVAL }
	c.mu.Lock()
	dl := c.rdeadline
	closed := c.closed
	c.mu.Unlock()
	if closed { return udpPkt{}, &OpError{Op: "read", Net: "udp", Err: ErrClosed} }
	if !dl.IsZero() {
		rem := time.Until(dl)
		if rem <= 0 {
			select {
			case p := <-c.inbox:
				return p, nil
			default:
				return udpPkt{}, &OpError{Op: "read", Net: "udp", Err: os.ErrDeadlineExceeded}
			}
		}
		tm := time.NewTimer(rem)
		defer tm.Stop()
		select {
		case p := <-c.inbox:
			return p, nil
		case <-c.done:
			return udpPkt{}, &OpError{Op: "read", Net: "udp", Err: ErrClosed}
		case <-tm.C:
			return udpPkt{}, &OpError{Op: "read", Net: "udp", Err: os.ErrDeadlineExceeded}
		}
	}
	select {
	case p := <-c.inbox:
		return p, nil
	case <-c.done:
		return udpPkt{}, &OpError{Op: "read", Net: "udp", Err: ErrClosed}
	}
}
func (c *UDPConn) sendPkt(b []byte, dst *UDPAddr) (int, error) {
	if c == nil || c.inbox == nil { return 0, syscall.EINVAL }
	c.mu.Lock()
	closed := c.closed
	c.mu.Unlock()
	if closed { return 0, &OpError{Op: "write", Net: "udp", Err: ErrClosed} }
	if dst == nil { return 0, &OpError{Op: "write", Net: "udp", Err: errors.New("missing address")} }
	cp := make([]byte, len(b))
	copy(cp, b)
	var fromCopy *UDPAddr
	if c.laddr != nil {
		ipCp := make(IP, len(c.laddr.IP))
		copy(ipCp, c.laddr.IP)
		fromCopy = &UDPAddr{IP: ipCp, Port: c.laddr.Port, Zone: c.laddr.Zone}
	}
	udpMu.Lock()
	peer := udpByPort[dst.Port]
	udpMu.Unlock()
	if peer != nil && peer.inbox != nil {
		select {
		case peer.inbox <- udpPkt{data: cp, from: fromCopy}:
		default:
		}
	}
	return len(b), nil
}
func (c *UDPConn) Read(b []byte) (int, error) {
	p, err := c.recvPkt()
	if err != nil { return 0, err }
	return copy(b, p.data), nil
}
func (c *UDPConn) Write(b []byte) (int, error) {
	if c == nil || c.raddr == nil { return 0, &OpError{Op: "write", Net: "udp", Err: errors.New("not connected")} }
	return c.sendPkt(b, c.raddr)
}
func (c *UDPConn) ReadFrom(b []byte) (int, Addr, error) {
	n, ua, err := c.ReadFromUDP(b)
	if err != nil { return 0, nil, err }
	return n, ua, nil
}
func (c *UDPConn) ReadFromUDP(b []byte) (int, *UDPAddr, error) {
	p, err := c.recvPkt()
	if err != nil { return 0, nil, err }
	return copy(b, p.data), p.from, nil
}
func (c *UDPConn) WriteTo(b []byte, addr Addr) (int, error) {
	if c != nil && c.raddr != nil { return 0, &OpError{Op: "write", Net: "udp", Err: ErrWriteToConnected} }
	ua, ok := addr.(*UDPAddr)
	if !ok || ua == nil { return 0, &OpError{Op: "write", Net: "udp", Err: errors.New("invalid UDP address")} }
	return c.sendPkt(b, ua)
}
func (c *UDPConn) WriteToUDP(b []byte, addr *UDPAddr) (int, error) {
	if c != nil && c.raddr != nil { return 0, &OpError{Op: "write", Net: "udp", Err: ErrWriteToConnected} }
	return c.sendPkt(b, addr)
}
func (c *UDPConn) Close() error {
	if c == nil || c.inbox == nil { return syscall.EINVAL }
	c.mu.Lock()
	already := c.closed
	c.closed = true
	c.mu.Unlock()
	if already { return &OpError{Op: "close", Net: "udp", Err: ErrClosed} }
	c.once.Do(func() { close(c.done) })
	if c.laddr != nil {
		udpMu.Lock()
		if udpByPort[c.laddr.Port] == c { delete(udpByPort, c.laddr.Port) }
		udpMu.Unlock()
	}
	return nil
}
func (c *UDPConn) LocalAddr() Addr { if c == nil || c.laddr == nil { return nil }; return c.laddr }
func (c *UDPConn) RemoteAddr() Addr { if c == nil || c.raddr == nil { return nil }; return c.raddr }
func (c *UDPConn) SetDeadline(t time.Time) error { return c.SetReadDeadline(t) }
func (c *UDPConn) SetReadDeadline(t time.Time) error {
	if c == nil || c.inbox == nil { return syscall.EINVAL }
	c.mu.Lock()
	c.rdeadline = t
	c.mu.Unlock()
	return nil
}
func (c *UDPConn) SetWriteDeadline(t time.Time) error {
	if c == nil || c.inbox == nil { return syscall.EINVAL }
	return nil
}
func (c *UDPConn) SetReadBuffer(bytes int) error { return nil }
func (c *UDPConn) SetWriteBuffer(bytes int) error { return nil }
func (c *UDPConn) ReadFromUDPAddrPort(b []byte) (int, netip.AddrPort, error) {
	n, ua, err := c.ReadFromUDP(b)
	if err != nil { return 0, netip.AddrPort{}, err }
	if ua == nil { return n, netip.AddrPort{}, nil }
	return n, ua.AddrPort(), nil
}
func (c *UDPConn) WriteToUDPAddrPort(b []byte, addr netip.AddrPort) (int, error) {
	return c.WriteToUDP(b, UDPAddrFromAddrPort(addr))
}
func (c *UDPConn) ReadMsgUDP(b, oob []byte) (n, oobn, flags int, addr *UDPAddr, err error) {
	n, addr, err = c.ReadFromUDP(b)
	return n, 0, 0, addr, err
}
func (c *UDPConn) WriteMsgUDP(b, oob []byte, addr *UDPAddr) (n, oobn int, err error) {
	dst := addr
	if dst == nil && c != nil { dst = c.raddr }
	n, err = c.sendPkt(b, dst)
	return n, 0, err
}
func (c *UDPConn) ReadMsgUDPAddrPort(b, oob []byte) (n, oobn, flags int, addr netip.AddrPort, err error) {
	n, ua, err := c.ReadFromUDP(b)
	if err != nil { return 0, 0, 0, netip.AddrPort{}, err }
	if ua == nil { return n, 0, 0, netip.AddrPort{}, nil }
	return n, 0, 0, ua.AddrPort(), nil
}
func (c *UDPConn) WriteMsgUDPAddrPort(b, oob []byte, addr netip.AddrPort) (n, oobn int, err error) {
	var dst *UDPAddr
	if addr.IsValid() { dst = UDPAddrFromAddrPort(addr) } else if c != nil { dst = c.raddr }
	n, err = c.sendPkt(b, dst)
	return n, 0, err
}
func (c *UDPConn) File() (*os.File, error) { return nil, errors.New("not supported") }
func (c *UDPConn) SyscallConn() (syscall.RawConn, error) { return nil, syscall.EINVAL }

type IPConn struct { valid bool; laddr *IPAddr; raddr *IPAddr }
func (c *IPConn) Read(b []byte) (int, error) { return 0, syscall.EINVAL }
func (c *IPConn) Write(b []byte) (int, error) { return 0, syscall.EINVAL }
func (c *IPConn) ReadFrom(b []byte) (int, Addr, error) { return 0, nil, syscall.EINVAL }
func (c *IPConn) ReadFromIP(b []byte) (int, *IPAddr, error) { return 0, nil, syscall.EINVAL }
func (c *IPConn) WriteTo(b []byte, addr Addr) (int, error) { return 0, syscall.EINVAL }
func (c *IPConn) WriteToIP(b []byte, addr *IPAddr) (int, error) { return 0, syscall.EINVAL }
func (c *IPConn) ReadMsgIP(b, oob []byte) (n, oobn, flags int, addr *IPAddr, err error) { return 0, 0, 0, nil, syscall.EINVAL }
func (c *IPConn) WriteMsgIP(b, oob []byte, addr *IPAddr) (n, oobn int, err error) { return 0, 0, syscall.EINVAL }
func (c *IPConn) Close() error { return syscall.EINVAL }
func (c *IPConn) LocalAddr() Addr { if c == nil || !c.valid || c.laddr == nil { return nil }; return c.laddr }
func (c *IPConn) RemoteAddr() Addr { if c == nil || !c.valid || c.raddr == nil { return nil }; return c.raddr }
func (c *IPConn) SetDeadline(t time.Time) error { return syscall.EINVAL }
func (c *IPConn) SetReadDeadline(t time.Time) error { return syscall.EINVAL }
func (c *IPConn) SetWriteDeadline(t time.Time) error { return syscall.EINVAL }
func (c *IPConn) SetReadBuffer(bytes int) error { return syscall.EINVAL }
func (c *IPConn) SetWriteBuffer(bytes int) error { return syscall.EINVAL }
func (c *IPConn) File() (*os.File, error) {
	if c == nil || !c.valid { panic("invalid IPConn") }
	return nil, errors.New("not supported")
}
func (c *IPConn) SyscallConn() (syscall.RawConn, error) { return nil, syscall.EINVAL }

type unixPkt struct {
	data []byte
	from *UnixAddr
}
var (
	unixMu        sync.Mutex
	unixListeners = map[string]*UnixListener{}
	unixGrams     = map[string]*UnixConn{}
)
type UnixConn struct {
	laddr     *UnixAddr
	raddr     *UnixAddr
	stream    Conn
	inbox     chan unixPkt
	done      chan struct{}
	once      sync.Once
	closed    bool
	mu        sync.Mutex
	rdeadline time.Time
}
func (c *UnixConn) recvUnixPkt() (unixPkt, error) {
	if c == nil || c.inbox == nil { return unixPkt{}, syscall.EINVAL }
	c.mu.Lock()
	dl := c.rdeadline
	closed := c.closed
	c.mu.Unlock()
	if closed { return unixPkt{}, &OpError{Op: "read", Net: "unixgram", Err: ErrClosed} }
	if !dl.IsZero() {
		rem := time.Until(dl)
		if rem <= 0 {
			select {
			case p := <-c.inbox:
				return p, nil
			default:
				return unixPkt{}, &OpError{Op: "read", Net: "unixgram", Err: os.ErrDeadlineExceeded}
			}
		}
		tm := time.NewTimer(rem)
		defer tm.Stop()
		select {
		case p := <-c.inbox:
			return p, nil
		case <-c.done:
			return unixPkt{}, &OpError{Op: "read", Net: "unixgram", Err: ErrClosed}
		case <-tm.C:
			return unixPkt{}, &OpError{Op: "read", Net: "unixgram", Err: os.ErrDeadlineExceeded}
		}
	}
	select {
	case p := <-c.inbox:
		return p, nil
	case <-c.done:
		return unixPkt{}, &OpError{Op: "read", Net: "unixgram", Err: ErrClosed}
	}
}
func (c *UnixConn) sendUnixPkt(b []byte, dst *UnixAddr) (int, error) {
	if c == nil || c.inbox == nil { return 0, syscall.EINVAL }
	if dst == nil || dst.Name == "" { return 0, &OpError{Op: "write", Net: "unixgram", Err: errors.New("missing address")} }
	cp := make([]byte, len(b))
	copy(cp, b)
	var fromCopy *UnixAddr
	if c.laddr != nil { fromCopy = &UnixAddr{Name: c.laddr.Name, Net: c.laddr.Net} }
	unixMu.Lock()
	peer := unixGrams[dst.Name]
	unixMu.Unlock()
	if peer == nil || peer.inbox == nil {
		return 0, &OpError{Op: "write", Net: "unixgram", Err: errors.New("no such unixgram peer")}
	}
	select {
	case peer.inbox <- unixPkt{data: cp, from: fromCopy}:
	default:
	}
	return len(b), nil
}
func (c *UnixConn) Read(b []byte) (int, error) {
	if c == nil { return 0, syscall.EINVAL }
	if c.stream != nil { return c.stream.Read(b) }
	p, err := c.recvUnixPkt()
	if err != nil { return 0, err }
	return copy(b, p.data), nil
}
func (c *UnixConn) Write(b []byte) (int, error) {
	if c == nil { return 0, syscall.EINVAL }
	if c.stream != nil { return c.stream.Write(b) }
	return c.sendUnixPkt(b, c.raddr)
}
func (c *UnixConn) ReadFrom(b []byte) (int, Addr, error) {
	n, ua, err := c.ReadFromUnix(b)
	if err != nil { return 0, nil, err }
	return n, ua, nil
}
func (c *UnixConn) ReadFromUnix(b []byte) (int, *UnixAddr, error) {
	p, err := c.recvUnixPkt()
	if err != nil { return 0, nil, err }
	return copy(b, p.data), p.from, nil
}
func (c *UnixConn) WriteTo(b []byte, addr Addr) (int, error) {
	ua, ok := addr.(*UnixAddr)
	if !ok || ua == nil { return 0, &OpError{Op: "write", Net: "unixgram", Err: errors.New("invalid Unix address")} }
	return c.sendUnixPkt(b, ua)
}
func (c *UnixConn) WriteToUnix(b []byte, addr *UnixAddr) (int, error) {
	return c.sendUnixPkt(b, addr)
}
func (c *UnixConn) ReadMsgUnix(b, oob []byte) (n, oobn, flags int, addr *UnixAddr, err error) {
	n, addr, err = c.ReadFromUnix(b)
	return n, 0, 0, addr, err
}
func (c *UnixConn) WriteMsgUnix(b, oob []byte, addr *UnixAddr) (n, oobn int, err error) {
	dst := addr
	if dst == nil && c != nil { dst = c.raddr }
	n, err = c.sendUnixPkt(b, dst)
	return n, 0, err
}
func (c *UnixConn) Close() error {
	if c == nil { return syscall.EINVAL }
	if c.stream != nil { return c.stream.Close() }
	c.mu.Lock()
	c.closed = true
	c.mu.Unlock()
	if c.done != nil { c.once.Do(func() { close(c.done) }) }
	if c.laddr != nil && c.laddr.Name != "" {
		unixMu.Lock()
		if unixGrams[c.laddr.Name] == c { delete(unixGrams, c.laddr.Name) }
		unixMu.Unlock()
	}
	return nil
}
func (c *UnixConn) CloseRead() error { return nil }
func (c *UnixConn) CloseWrite() error { return nil }
func (c *UnixConn) LocalAddr() Addr { if c == nil || c.laddr == nil { return nil }; return c.laddr }
func (c *UnixConn) RemoteAddr() Addr { if c == nil || c.raddr == nil { return nil }; return c.raddr }
func (c *UnixConn) SetDeadline(t time.Time) error { return c.SetReadDeadline(t) }
func (c *UnixConn) SetReadDeadline(t time.Time) error {
	if c == nil { return syscall.EINVAL }
	c.mu.Lock()
	c.rdeadline = t
	c.mu.Unlock()
	return nil
}
func (c *UnixConn) SetWriteDeadline(t time.Time) error { return nil }
func (c *UnixConn) SetReadBuffer(bytes int) error { return nil }
func (c *UnixConn) SetWriteBuffer(bytes int) error { return nil }
func (c *UnixConn) File() (*os.File, error) { return nil, errors.New("not supported") }
func (c *UnixConn) SyscallConn() (syscall.RawConn, error) { return nil, syscall.EINVAL }

type UnixListener struct {
	addr          *UnixAddr
	acceptCh      chan *UnixConn
	done          chan struct{}
	once          sync.Once
	unlinkOnClose bool
}
func (l *UnixListener) Accept() (Conn, error) { return l.AcceptUnix() }
func (l *UnixListener) AcceptUnix() (*UnixConn, error) {
	if l == nil || l.acceptCh == nil { return nil, ErrClosed }
	select {
	case c := <-l.acceptCh:
		return c, nil
	case <-l.done:
		return nil, &OpError{Op: "accept", Net: "unix", Err: ErrClosed}
	}
}
func (l *UnixListener) Close() error {
	if l == nil { return syscall.EINVAL }
	l.once.Do(func() {
		if l.done != nil { close(l.done) }
		if l.addr != nil {
			unixMu.Lock()
			if unixListeners[l.addr.Name] == l { delete(unixListeners, l.addr.Name) }
			unixMu.Unlock()
			if l.unlinkOnClose && l.addr.Name != "" { _ = os.Remove(l.addr.Name) }
		}
	})
	return nil
}
func (l *UnixListener) Addr() Addr { if l == nil || l.addr == nil { return nil }; return l.addr }
func (l *UnixListener) SetUnlinkOnClose(unlink bool) { if l != nil { l.unlinkOnClose = unlink } }
func (l *UnixListener) SetDeadline(t time.Time) error { return nil }
func (l *UnixListener) File() (*os.File, error) { return nil, errors.New("not supported") }
func (l *UnixListener) SyscallConn() (syscall.RawConn, error) { return nil, syscall.EINVAL }

func allocUDPConn(laddr, raddr *UDPAddr) *UDPConn {
	udpMu.Lock()
	port := 0
	var ip IP
	if laddr != nil {
		port = laddr.Port
		if len(laddr.IP) > 0 { ip = laddr.IP }
	}
	if len(ip) == 0 { ip = IPv4(127, 0, 0, 1) }
	if port == 0 {
		for {
			udpNextPort++
			if udpNextPort > 60000 { udpNextPort = 41000 }
			if _, exists := udpByPort[udpNextPort]; !exists {
				port = udpNextPort
				break
			}
		}
	}
	c := &UDPConn{
		laddr: &UDPAddr{IP: ip, Port: port},
		raddr: raddr,
		inbox: make(chan udpPkt, 64),
		done:  make(chan struct{}),
	}
	udpByPort[port] = c
	udpMu.Unlock()
	return c
}
func DialUDP(network string, laddr, raddr *UDPAddr) (*UDPConn, error) {
	if network != "udp" && network != "udp4" && network != "udp6" {
		return nil, &OpError{Op: "dial", Net: network, Err: UnknownNetworkError(network)}
	}
	if raddr == nil { return nil, &OpError{Op: "dial", Net: network, Err: errors.New("missing address")} }
	return allocUDPConn(laddr, raddr), nil
}
func ListenUDP(network string, laddr *UDPAddr) (*UDPConn, error) {
	if network != "udp" && network != "udp4" && network != "udp6" {
		return nil, &OpError{Op: "listen", Net: network, Err: UnknownNetworkError(network)}
	}
	return allocUDPConn(laddr, nil), nil
}
func ListenMulticastUDP(network string, ifi *Interface, gaddr *UDPAddr) (*UDPConn, error) {
	return ListenUDP(network, gaddr)
}
func ListenPacket(network, address string) (PacketConn, error) {
	if network == "udp" || network == "udp4" || network == "udp6" {
		ua, err := ResolveUDPAddr(network, address)
		if err != nil { return nil, err }
		return ListenUDP(network, ua)
	}
	if network == "unixgram" {
		return ListenUnixgram(network, &UnixAddr{Name: address, Net: network})
	}
	return nil, &OpError{Op: "listen", Net: network, Err: UnknownNetworkError(network)}
}
func DialIP(network string, laddr, raddr *IPAddr) (*IPConn, error) {
	if network != "ip" && network != "ip4" && network != "ip6" && len(network) < 4 {
		return nil, &OpError{Op: "dial", Net: network, Err: UnknownNetworkError(network)}
	}
	return nil, &OpError{Op: "dial", Net: network, Err: UnknownNetworkError(network)}
}
func ListenIP(network string, laddr *IPAddr) (*IPConn, error) {
	return nil, &OpError{Op: "listen", Net: network, Err: UnknownNetworkError(network)}
}
func ListenUnix(network string, laddr *UnixAddr) (*UnixListener, error) {
	if network != "unix" && network != "unixpacket" {
		return nil, &OpError{Op: "listen", Net: network, Err: UnknownNetworkError(network)}
	}
	if laddr == nil || laddr.Name == "" {
		return nil, &OpError{Op: "listen", Net: network, Err: errors.New("missing address")}
	}
	if f, ferr := os.Create(laddr.Name); ferr == nil { _ = f.Close() }
	ln := &UnixListener{
		addr:          &UnixAddr{Name: laddr.Name, Net: network},
		acceptCh:      make(chan *UnixConn, 16),
		done:          make(chan struct{}),
		unlinkOnClose: true,
	}
	unixMu.Lock()
	unixListeners[laddr.Name] = ln
	unixMu.Unlock()
	return ln, nil
}
func ListenUnixgram(network string, laddr *UnixAddr) (*UnixConn, error) {
	if network != "unixgram" {
		return nil, &OpError{Op: "listen", Net: network, Err: UnknownNetworkError(network)}
	}
	if laddr == nil || laddr.Name == "" {
		return nil, &OpError{Op: "listen", Net: network, Err: errors.New("missing address")}
	}
	if f, ferr := os.Create(laddr.Name); ferr == nil { _ = f.Close() }
	c := &UnixConn{
		laddr: &UnixAddr{Name: laddr.Name, Net: network},
		inbox: make(chan unixPkt, 64),
		done:  make(chan struct{}),
	}
	unixMu.Lock()
	unixGrams[laddr.Name] = c
	unixMu.Unlock()
	return c, nil
}
func DialUnix(network string, laddr, raddr *UnixAddr) (*UnixConn, error) {
	if network == "unixgram" {
		if raddr == nil || raddr.Name == "" {
			return nil, &OpError{Op: "dial", Net: network, Err: errors.New("missing address")}
		}
		la := laddr
		if la != nil && la.Name != "" {
			if f, ferr := os.Create(la.Name); ferr == nil { _ = f.Close() }
		} else {
			la = &UnixAddr{Name: "", Net: network}
		}
		c := &UnixConn{
			laddr: &UnixAddr{Name: la.Name, Net: network},
			raddr: &UnixAddr{Name: raddr.Name, Net: network},
			inbox: make(chan unixPkt, 64),
			done:  make(chan struct{}),
		}
		if la.Name != "" {
			unixMu.Lock()
			unixGrams[la.Name] = c
			unixMu.Unlock()
		}
		return c, nil
	}
	if network != "unix" && network != "unixpacket" {
		return nil, &OpError{Op: "dial", Net: network, Err: UnknownNetworkError(network)}
	}
	if raddr == nil || raddr.Name == "" {
		return nil, &OpError{Op: "dial", Net: network, Err: errors.New("missing address")}
	}
	unixMu.Lock()
	ln := unixListeners[raddr.Name]
	unixMu.Unlock()
	if ln == nil {
		return nil, &OpError{Op: "dial", Net: network, Err: errors.New("connection refused")}
	}
	c1, c2 := Pipe()
	la := laddr
	if la == nil { la = &UnixAddr{Name: "", Net: network} }
	srv := &UnixConn{laddr: ln.addr, raddr: la, stream: c2}
	cli := &UnixConn{laddr: la, raddr: &UnixAddr{Name: raddr.Name, Net: network}, stream: c1}
	select {
	case ln.acceptCh <- srv:
		return cli, nil
	case <-ln.done:
		c1.Close()
		c2.Close()
		return nil, &OpError{Op: "dial", Net: network, Err: ErrClosed}
	}
}
func FileConn(f *os.File) (Conn, error) { return nil, errors.New("FileConn unsupported") }
func FileListener(f *os.File) (Listener, error) { return nil, errors.New("FileListener unsupported") }
func FilePacketConn(f *os.File) (PacketConn, error) { return nil, errors.New("FilePacketConn unsupported") }

type Buffers [][]byte
func (v *Buffers) consume(n int64) {
	for len(*v) > 0 {
		ln0 := int64(len((*v)[0]))
		if ln0 > n { (*v)[0] = (*v)[0][n:]; return }
		n -= ln0
		(*v)[0] = nil
		*v = (*v)[1:]
	}
}
func (v *Buffers) WriteTo(w io.Writer) (int64, error) {
	var total int64
	for _, b := range *v {
		if len(b) == 0 { continue }
		n, err := w.Write(b)
		total += int64(n)
		if err != nil { v.consume(total); return total, err }
	}
	v.consume(total)
	return total, nil
}
func (v *Buffers) Read(p []byte) (int, error) {
	var n int
	for len(p) > 0 && len(*v) > 0 {
		n0 := copy(p, (*v)[0])
		v.consume(int64(n0))
		p = p[n0:]
		n += n0
	}
	if len(*v) == 0 && n == 0 { return 0, io.EOF }
	return n, nil
}

type MX struct { Host string; Pref uint16 }
type NS struct { Host string }
type SRV struct { Target string; Port uint16; Priority uint16; Weight uint16 }
type Resolver struct {
	PreferGo bool
	StrictErrors bool
	Dial func(ctx context.Context, network, address string) (Conn, error)
}
func (r *Resolver) LookupHost(ctx context.Context, host string) ([]string, error) { return LookupHost(host) }
func (r *Resolver) LookupIP(ctx context.Context, network, host string) ([]IP, error) { return LookupIP(host) }
func (r *Resolver) LookupIPAddr(ctx context.Context, host string) ([]IPAddr, error) {
	ips, err := LookupIP(host)
	if err != nil { return nil, err }
	out := make([]IPAddr, len(ips))
	for i, ip := range ips { out[i] = IPAddr{IP: ip} }
	return out, nil
}
func (r *Resolver) LookupNetIP(ctx context.Context, network, host string) ([]netip.Addr, error) {
	ips, err := LookupIP(host)
	if err != nil { return nil, err }
	var out []netip.Addr
	for _, ip := range ips { if a, ok := netip.AddrFromSlice(ip); ok { out = append(out, a) } }
	return out, nil
}
func (r *Resolver) LookupPort(ctx context.Context, network, service string) (int, error) { return LookupPort(network, service) }
func (r *Resolver) LookupAddr(ctx context.Context, addr string) ([]string, error) { return LookupAddr(addr) }
func (r *Resolver) LookupCNAME(ctx context.Context, host string) (string, error) { return LookupCNAME(host) }
func (r *Resolver) LookupMX(ctx context.Context, name string) ([]*MX, error) { return LookupMX(name) }
func (r *Resolver) LookupNS(ctx context.Context, name string) ([]*NS, error) { return LookupNS(name) }
func (r *Resolver) LookupSRV(ctx context.Context, service, proto, name string) (string, []*SRV, error) { return LookupSRV(service, proto, name) }
func (r *Resolver) LookupTXT(ctx context.Context, name string) ([]string, error) { return LookupTXT(name) }
func LookupHost(host string) ([]string, error) {
	if host == "localhost" { return []string{"127.0.0.1"}, nil }
	if ip := ParseIP(host); ip != nil { return []string{ip.String()}, nil }
	return nil, &DNSError{Err: "no such host", Name: host, IsNotFound: true}
}
func LookupIP(host string) ([]IP, error) {
	if host == "localhost" { return []IP{IPv4(127, 0, 0, 1)}, nil }
	if ip := ParseIP(host); ip != nil { return []IP{ip}, nil }
	return nil, &DNSError{Err: "no such host", Name: host, IsNotFound: true}
}
func LookupPort(network, service string) (int, error) {
	if n, err := strconv.Atoi(service); err == nil && n >= 0 && n <= 65535 { return n, nil }
	switch service {
	case "http": return 80, nil
	case "https": return 443, nil
	case "ssh": return 22, nil
	case "smtp": return 25, nil
	case "domain", "dns": return 53, nil
	case "ftp": return 21, nil
	}
	return 0, &AddrError{Err: "unknown port", Addr: network + "/" + service}
}
func LookupAddr(addr string) ([]string, error) {
	if addr == "127.0.0.1" || addr == "::1" { return []string{"localhost."}, nil }
	return nil, &DNSError{Err: "no such host", Name: addr, IsNotFound: true}
}
func LookupCNAME(host string) (string, error) { return host + ".", nil }
func LookupMX(name string) ([]*MX, error) { return nil, &DNSError{Err: "no such host", Name: name, IsNotFound: true} }
func LookupNS(name string) ([]*NS, error) { return nil, &DNSError{Err: "no such host", Name: name, IsNotFound: true} }
func LookupSRV(service, proto, name string) (string, []*SRV, error) { return "", nil, &DNSError{Err: "no such host", Name: name, IsNotFound: true} }
func LookupTXT(name string) ([]string, error) { return nil, &DNSError{Err: "no such host", Name: name, IsNotFound: true} }

type Interface struct {
	Index int
	MTU int
	Name string
	HardwareAddr HardwareAddr
	Flags Flags
}
func (ifi *Interface) Addrs() ([]Addr, error) {
	return []Addr{&IPNet{IP: IPv4(127, 0, 0, 1), Mask: CIDRMask(8, 32)}}, nil
}
func (ifi *Interface) MulticastAddrs() ([]Addr, error) { return nil, nil }
func Interfaces() ([]Interface, error) {
	return []Interface{{Index: 1, MTU: 16384, Name: "lo0", Flags: FlagUp | FlagLoopback | FlagRunning}}, nil
}
func InterfaceAddrs() ([]Addr, error) {
	return []Addr{&IPNet{IP: IPv4(127, 0, 0, 1), Mask: CIDRMask(8, 32)}}, nil
}
func InterfaceByIndex(index int) (*Interface, error) {
	if index == 1 { return &Interface{Index: 1, MTU: 16384, Name: "lo0", Flags: FlagUp | FlagLoopback | FlagRunning}, nil }
	return nil, errors.New("no such network interface")
}
func InterfaceByName(name string) (*Interface, error) {
	if name == "lo0" || name == "lo" { return &Interface{Index: 1, MTU: 16384, Name: name, Flags: FlagUp | FlagLoopback | FlagRunning}, nil }
	return nil, errors.New("no such network interface")
}
