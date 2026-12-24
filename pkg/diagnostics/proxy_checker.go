package diagnostics

import (
	"bufio"
	"crypto/tls"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/url"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/blackalex1/sentinel-core/pkg/ast"
	"github.com/blackalex1/sentinel-core/pkg/common"
	"github.com/blackalex1/sentinel-core/pkg/parser"
)

// ProxyBatchResult represents check result for a single proxy
type ProxyBatchResult struct {
	ProxyURL  string  `json:"proxyUrl"`
	Protocol  string  `json:"protocol,omitempty"`
	Name      string  `json:"name,omitempty"`
	Success   bool    `json:"success"`
	LatencyMs float64 `json:"latencyMs"`
	Error     string  `json:"error,omitempty"`
}

// CheckSocks5Direct performs high-performance RFC 1928 SOCKS5 handshake and HTTP/TLS probe
func CheckSocks5Direct(proxyHostPort, targetHost string, targetPort int, useTLS bool, timeout time.Duration) (bool, float64, error) {
	return CheckSocks5DirectWithAuth(proxyHostPort, "", "", targetHost, targetPort, useTLS, timeout)
}

// CheckSocks5DirectWithAuth performs SOCKS5 handshake (RFC 1928 / RFC 1929 auth) and HTTP/TLS probe
func CheckSocks5DirectWithAuth(proxyHostPort, username, password, targetHost string, targetPort int, useTLS bool, timeout time.Duration) (bool, float64, error) {
	start := time.Now()
	conn, err := net.DialTimeout("tcp", proxyHostPort, timeout)
	if err != nil {
		return false, 0, err
	}
	defer common.CloseQuietly(conn)
	_ = conn.SetDeadline(time.Now().Add(timeout))

	// 1. SOCKS5 greeting (no auth, plus user/pass if credentials are supplied)
	if username != "" || password != "" {
		if _, err := conn.Write([]byte{0x05, 0x02, 0x00, 0x02}); err != nil {
			return false, 0, err
		}
	} else {
		if _, err := conn.Write([]byte{0x05, 0x01, 0x00}); err != nil {
			return false, 0, err
		}
	}
	authResp := make([]byte, 2)
	if _, err := io.ReadFull(conn, authResp); err != nil {
		return false, 0, err
	}
	if authResp[0] != 0x05 {
		return false, 0, fmt.Errorf("socks5 invalid version: %v", authResp[0])
	}
	if authResp[1] == 0x02 {
		if username == "" && password == "" {
			return false, 0, fmt.Errorf("socks5 server requires authentication")
		}
		if len(username) > 255 || len(password) > 255 {
			return false, 0, fmt.Errorf("socks5 credentials too long")
		}
		authReq := make([]byte, 0, 3+len(username)+len(password))
		authReq = append(authReq, 0x01, byte(len(username)))
		authReq = append(authReq, []byte(username)...)
		authReq = append(authReq, byte(len(password)))
		authReq = append(authReq, []byte(password)...)
		if _, err := conn.Write(authReq); err != nil {
			return false, 0, err
		}
		upResp := make([]byte, 2)
		if _, err := io.ReadFull(conn, upResp); err != nil {
			return false, 0, err
		}
		if upResp[1] != 0x00 {
			return false, 0, fmt.Errorf("socks5 username/password auth rejected: 0x%02x", upResp[1])
		}
	} else if authResp[1] != 0x00 {
		return false, 0, fmt.Errorf("socks5 auth rejected: %v", authResp)
	}

	// 2. SOCKS5 Connect to target host:port (domain name type 0x03)
	req := []byte{0x05, 0x01, 0x00, 0x03, byte(len(targetHost))}
	req = append(req, []byte(targetHost)...)
	portBuf := make([]byte, 2)
	binary.BigEndian.PutUint16(portBuf, uint16(targetPort))
	req = append(req, portBuf...)

	if _, err := conn.Write(req); err != nil {
		return false, 0, err
	}

	// Read reply
	replyHeader := make([]byte, 4)
	if _, err := io.ReadFull(conn, replyHeader); err != nil {
		return false, 0, err
	}
	if replyHeader[1] != 0x00 {
		return false, 0, fmt.Errorf("socks5 connect error: 0x%02x", replyHeader[1])
	}
	// Discard bound address
	switch replyHeader[3] {
	case 0x01: // IPv4
		_, _ = io.CopyN(io.Discard, conn, 4+2)
	case 0x03: // FQDN
		l := make([]byte, 1)
		_, _ = io.ReadFull(conn, l)
		_, _ = io.CopyN(io.Discard, conn, int64(l[0])+2)
	case 0x04: // IPv6
		_, _ = io.CopyN(io.Discard, conn, 16+2)
	}

	// 3. Send HTTP / TLS probe
	if useTLS {
		tlsConn := tls.Client(conn, &tls.Config{
			ServerName: targetHost,
			MinVersion: tls.VersionTLS12,
		})
		if err := tlsConn.Handshake(); err != nil {
			return false, 0, err
		}
		defer common.CloseQuietly(tlsConn)
		httpReq := fmt.Sprintf("GET / HTTP/1.1\r\nHost: %s\r\nUser-Agent: Mozilla/5.0\r\nConnection: close\r\n\r\n", targetHost)
		if _, err := tlsConn.Write([]byte(httpReq)); err != nil {
			return false, 0, err
		}
		respBuf := make([]byte, 12)
		if _, err := io.ReadFull(tlsConn, respBuf); err != nil {
			return false, 0, err
		}
		if !strings.HasPrefix(string(respBuf), "HTTP/") {
			return false, 0, fmt.Errorf("invalid http response: %s", string(respBuf))
		}
	} else {
		httpReq := fmt.Sprintf("GET /generate_204 HTTP/1.1\r\nHost: %s\r\nUser-Agent: Mozilla/5.0\r\nConnection: close\r\n\r\n", targetHost)
		if _, err := conn.Write([]byte(httpReq)); err != nil {
			return false, 0, err
		}
		respBuf := make([]byte, 12)
		if _, err := io.ReadFull(conn, respBuf); err != nil {
			return false, 0, err
		}
		if !strings.HasPrefix(string(respBuf), "HTTP/") {
			return false, 0, fmt.Errorf("invalid http response: %s", string(respBuf))
		}
	}

	latency := float64(time.Since(start).Microseconds()) / 1000.0
	return true, latency, nil
}

// CheckHTTPProxyDirect performs an HTTP CONNECT tunnel probe against HTTP/HTTPS proxies
func CheckHTTPProxyDirect(proxyHostPort, username, password, targetHost string, targetPort int, proxyTLS, targetTLS bool, timeout time.Duration) (bool, float64, error) {
	start := time.Now()
	rawConn, err := net.DialTimeout("tcp", proxyHostPort, timeout)
	if err != nil {
		return false, 0, err
	}
	var conn net.Conn = rawConn
	if proxyTLS {
		host, _, splitErr := net.SplitHostPort(proxyHostPort)
		if splitErr != nil {
			host = proxyHostPort
		}
		tlsConn := tls.Client(rawConn, &tls.Config{
			ServerName: host,
			MinVersion: tls.VersionTLS12,
		})
		_ = tlsConn.SetDeadline(time.Now().Add(timeout))
		if err := tlsConn.Handshake(); err != nil {
			common.CloseQuietly(rawConn)
			return false, 0, err
		}
		conn = tlsConn
	}
	defer common.CloseQuietly(conn)
	_ = conn.SetDeadline(time.Now().Add(timeout))

	targetAddr := net.JoinHostPort(targetHost, fmt.Sprintf("%d", targetPort))
	var reqBuilder strings.Builder
	fmt.Fprintf(&reqBuilder, "CONNECT %s HTTP/1.1\r\nHost: %s\r\n", targetAddr, targetAddr)
	if username != "" || password != "" {
		creds := base64.StdEncoding.EncodeToString([]byte(username + ":" + password))
		fmt.Fprintf(&reqBuilder, "Proxy-Authorization: Basic %s\r\n", creds)
	}
	reqBuilder.WriteString("Connection: keep-alive\r\n\r\n")
	if _, err := conn.Write([]byte(reqBuilder.String())); err != nil {
		return false, 0, err
	}

	br := bufio.NewReader(conn)
	statusLine, err := br.ReadString('\n')
	if err != nil {
		return false, 0, err
	}
	if !strings.Contains(statusLine, " 200") {
		return false, 0, fmt.Errorf("http proxy CONNECT rejected: %s", strings.TrimSpace(statusLine))
	}
	for {
		hdrLine, err := br.ReadString('\n')
		if err != nil {
			return false, 0, err
		}
		if hdrLine == "\r\n" || hdrLine == "\n" {
			break
		}
	}

	if targetTLS {
		tlsConn := tls.Client(conn, &tls.Config{
			ServerName: targetHost,
			MinVersion: tls.VersionTLS12,
		})
		if err := tlsConn.Handshake(); err != nil {
			return false, 0, err
		}
		defer common.CloseQuietly(tlsConn)
	}
	return true, float64(time.Since(start).Microseconds()) / 1000.0, nil
}

// CheckVLESSRealityProbe checks TCP/UDP & TLS/Reality handshake responsiveness for VLESS/Reality, Trojan, Hysteria2, TUIC, WireGuard, or SS nodes
func CheckVLESSRealityProbe(profile *ast.ServerProfile, timeout time.Duration) (bool, float64, error) {
	if profile == nil || profile.Address == "" || profile.Port <= 0 {
		return false, 0, fmt.Errorf("invalid server profile")
	}

	addr := net.JoinHostPort(profile.Address, fmt.Sprintf("%d", profile.Port))
	start := time.Now()
	protoLower := strings.ToLower(string(profile.Protocol))

	// Pure UDP/QUIC protocols (Hysteria2, TUIC, WireGuard) must NOT be probed via TCP Dial.
	if protoLower == "hysteria2" || protoLower == "hy2" || protoLower == "tuic" || protoLower == "wireguard" || protoLower == "wg" {
		udpConn, err := net.DialTimeout("udp", addr, timeout)
		if err != nil {
			return false, 0, err
		}
		defer common.CloseQuietly(udpConn)
		_ = udpConn.SetDeadline(time.Now().Add(timeout))
		// Send minimal non-empty UDP datagram; closed ports return ICMP port-unreachable on Read/Write.
		probe := make([]byte, 32)
		if _, err := udpConn.Write(probe); err != nil {
			return false, 0, err
		}
		buf := make([]byte, 64)
		_, readErr := udpConn.Read(buf)
		if readErr != nil {
			var netErr net.Error
			if !errors.As(readErr, &netErr) || !netErr.Timeout() {
				if !errors.Is(readErr, os.ErrDeadlineExceeded) {
					return false, 0, readErr
				}
			}
		}
		return true, float64(time.Since(start).Microseconds()) / 1000.0, nil
	}

	conn, err := net.DialTimeout("tcp", addr, timeout)
	if err != nil {
		return false, 0, err
	}
	defer common.CloseQuietly(conn)
	_ = conn.SetDeadline(time.Now().Add(timeout))

	if profile.Security == "none" || profile.Security == "" {
		// Shadowsocks speaks custom encrypted framing (won't reply HTTP); still ensure socket isn't immediately reset/EOF.
		httpReq := fmt.Sprintf("GET / HTTP/1.1\r\nHost: %s\r\nConnection: close\r\n\r\n", profile.Address)
		if _, wErr := conn.Write([]byte(httpReq)); wErr != nil {
			return false, 0, wErr
		}
		respBuf := make([]byte, 12)
		n, rErr := conn.Read(respBuf)
		if rErr != nil {
			var netErr net.Error
			isTimeout := (errors.As(rErr, &netErr) && netErr.Timeout()) || errors.Is(rErr, os.ErrDeadlineExceeded)
			if protoLower == "shadowsocks" && isTimeout {
				return true, float64(time.Since(start).Microseconds()) / 1000.0, nil
			}
			return false, 0, rErr
		}
		if n == 0 {
			return false, 0, fmt.Errorf("connection closed without response")
		}
		return true, float64(time.Since(start).Microseconds()) / 1000.0, nil
	}

	sni := profile.SNI
	if sni == "" {
		sni = profile.Address
	}

	alpn := profile.ALPN
	if len(alpn) == 0 {
		alpn = []string{"h2", "http/1.1"}
	}

	tlsConfig := &tls.Config{
		ServerName:         sni,
		NextProtos:         alpn,
		InsecureSkipVerify: profile.Insecure,
		MinVersion:         tls.VersionTLS12,
	}

	tlsConn := tls.Client(conn, tlsConfig)
	if err := tlsConn.Handshake(); err != nil {
		// Even if TLS handshake certificate validation fails on reality self-signed,
		// successful TLS server response proves TCP + Reality handshake reaches active server
		if !strings.Contains(err.Error(), "certificate") && !strings.Contains(err.Error(), "unknown authority") {
			return false, 0, err
		}
	}
	defer common.CloseQuietly(tlsConn)

	latency := float64(time.Since(start).Microseconds()) / 1000.0
	return true, latency, nil
}

// CheckProxyTarget tests any proxy (VLESS Reality, SOCKS5, HTTP, Hysteria2, Trojan, etc.)
func CheckProxyTarget(proxyStr, targetHost string, targetPort int, useTLS bool, timeout time.Duration) ProxyBatchResult {
	cleanProxy := strings.TrimSpace(proxyStr)
	if cleanProxy == "" {
		return ProxyBatchResult{ProxyURL: proxyStr, Success: false, Error: "empty proxy string"}
	}

	if targetHost == "" {
		targetHost = "api.telegram.org"
		targetPort = 443
		useTLS = true
	}
	if targetPort <= 0 {
		if useTLS {
			targetPort = 443
		} else {
			targetPort = 80
		}
	}
	if timeout <= 0 {
		timeout = 3500 * time.Millisecond
	}

	// 1. Check if proxyStr is a complex URI (vless://, hy2://, trojan://, ss://, etc.)
	if strings.Contains(cleanProxy, "://") && !strings.HasPrefix(cleanProxy, "socks5://") && !strings.HasPrefix(cleanProxy, "socks://") && !strings.HasPrefix(cleanProxy, "http://") && !strings.HasPrefix(cleanProxy, "https://") {
		profile, err := parser.ParseURI(cleanProxy)
		if err == nil && profile != nil {
			ok, latency, probeErr := CheckVLESSRealityProbe(profile, timeout)
			res := ProxyBatchResult{
				ProxyURL:  cleanProxy,
				Protocol:  string(profile.Protocol),
				Name:      profile.Name,
				Success:   ok,
				LatencyMs: latency,
			}
			if probeErr != nil {
				res.Error = cleanNetError(probeErr)
			}
			return res
		}
	}

	// 2. Standard SOCKS5 / HTTP proxy
	hostPort := cleanProxy
	scheme := "socks5"
	var username, password string
	if strings.Contains(cleanProxy, "://") {
		u, err := url.Parse(cleanProxy)
		if err == nil {
			hostPort = u.Host
			scheme = strings.ToLower(u.Scheme)
			if u.User != nil {
				username = u.User.Username()
				password, _ = u.User.Password()
			}
		}
	}

	if hostPort == "" {
		return ProxyBatchResult{ProxyURL: proxyStr, Success: false, Error: "empty host/port"}
	}

	var ok bool
	var latency float64
	var err error
	if scheme == "http" || scheme == "https" {
		ok, latency, err = CheckHTTPProxyDirect(hostPort, username, password, targetHost, targetPort, scheme == "https", useTLS, timeout)
	} else {
		scheme = "socks5"
		ok, latency, err = CheckSocks5DirectWithAuth(hostPort, username, password, targetHost, targetPort, useTLS, timeout)
	}
	res := ProxyBatchResult{
		ProxyURL:  proxyStr,
		Protocol:  scheme,
		Success:   ok,
		LatencyMs: latency,
	}
	if err != nil {
		res.Error = cleanNetError(err)
	}

	return res
}

// BatchCheckProxies checks hundreds of proxies/VLESS links in parallel with specified concurrency
func BatchCheckProxies(proxies []string, targetHost string, targetPort int, useTLS bool, timeout time.Duration, concurrency int) []ProxyBatchResult {
	if len(proxies) == 0 {
		return []ProxyBatchResult{}
	}
	if concurrency <= 0 {
		concurrency = 64
	}
	if timeout <= 0 {
		timeout = 3500 * time.Millisecond
	}

	results := make([]ProxyBatchResult, len(proxies))
	sem := make(chan struct{}, concurrency)
	var wg sync.WaitGroup

	for i, p := range proxies {
		wg.Add(1)
		go func(idx int, proxyAddr string) {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()

			results[idx] = CheckProxyTarget(proxyAddr, targetHost, targetPort, useTLS, timeout)
		}(i, p)
	}

	wg.Wait()
	return results
}

// FindFastestWorkingProxy scans proxies/VLESS links concurrently and returns the first/fastest responsive proxy
func FindFastestWorkingProxy(proxies []string, targetHost string, targetPort int, useTLS bool, timeout time.Duration, concurrency int) *ProxyBatchResult {
	allResults := BatchCheckProxies(proxies, targetHost, targetPort, useTLS, timeout, concurrency)
	var best *ProxyBatchResult
	for _, r := range allResults {
		if r.Success {
			if best == nil || r.LatencyMs < best.LatencyMs {
				resCopy := r
				best = &resCopy
			}
		}
	}
	return best
}
