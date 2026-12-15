// Package network provides network utilities for the 3x-ui web panel,
// including automatic HTTP to HTTPS redirection functionality.
package network

import (
	"bufio"
	"bytes"
	"fmt"
	"net"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// autoHTTPSReadTimeout bounds the first-read sniff below (M-1): a
// client that connects and then dribbles or withholds its first bytes
// must not hold the connection and its goroutine forever. It is a var
// so tests can shorten it.
var autoHTTPSReadTimeout = 10 * time.Second

// redirectDomain is the configured web domain (webDomain setting),
// set by the web server at startup. Empty means no domain is
// configured and any Host may be redirected — accessing the panel by
// IP is a legitimate deployment, and with no configured name there is
// nothing to validate the Host against.
var redirectDomain atomic.Value // string

// SetRedirectDomain records the configured web domain for the
// HTTP->HTTPS redirect check (L-22). Called by the web server before
// it starts accepting connections; safe to call again on restart.
func SetRedirectDomain(domain string) {
	redirectDomain.Store(strings.TrimSpace(domain))
}

func getRedirectDomain() string {
	if v := redirectDomain.Load(); v != nil {
		return v.(string)
	}
	return ""
}

// hostMatchesDomain reports whether a request Host header names the
// configured domain, ignoring any port. DNS names are
// case-insensitive, so the comparison is too.
func hostMatchesDomain(host, domain string) bool {
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}
	return strings.EqualFold(host, domain)
}

// AutoHttpsConn wraps a net.Conn to provide automatic HTTP to HTTPS redirection.
// It intercepts the first read to detect HTTP requests and responds with a 307 redirect
// to the HTTPS equivalent URL. Subsequent reads work normally for HTTPS connections.
type AutoHttpsConn struct {
	net.Conn

	firstBuf []byte
	bufStart int

	readRequestOnce sync.Once
}

// NewAutoHttpsConn creates a new AutoHttpsConn that wraps the given connection.
// It enables automatic redirection of HTTP requests to HTTPS.
func NewAutoHttpsConn(conn net.Conn) net.Conn {
	return &AutoHttpsConn{
		Conn: conn,
	}
}

func (c *AutoHttpsConn) readRequest() bool {
	c.firstBuf = make([]byte, 2048)
	// M-1: bound the sniff. The deadline covers only this first
	// read; it is cleared before returning so the TLS handshake and
	// the HTTP server's own header timeout govern the connection
	// from here on.
	_ = c.Conn.SetReadDeadline(time.Now().Add(autoHTTPSReadTimeout))
	n, err := c.Conn.Read(c.firstBuf)
	_ = c.Conn.SetReadDeadline(time.Time{})
	c.firstBuf = c.firstBuf[:n]
	if err != nil {
		return false
	}
	reader := bytes.NewReader(c.firstBuf)
	bufReader := bufio.NewReader(reader)
	request, err := http.ReadRequest(bufReader)
	if err != nil {
		return false
	}
	// L-22: the redirect target is built from the request Host, so
	// without a check anyone can make the panel 307 to an arbitrary
	// domain by sending a plain-HTTP request with a forged Host.
	// When a web domain is configured, only that host is redirected
	// (the port in Host is kept, so non-standard ports keep
	// working); anything else is closed without a response. With
	// no domain configured the Host is redirected as-is — IP access
	// is legitimate and there is no configured name to check.
	if domain := getRedirectDomain(); domain != "" && !hostMatchesDomain(request.Host, domain) {
		c.Close()
		c.firstBuf = nil
		return true
	}
	resp := http.Response{
		Header: http.Header{},
	}
	resp.StatusCode = http.StatusTemporaryRedirect
	location := fmt.Sprintf("https://%v%v", request.Host, request.RequestURI)
	resp.Header.Set("Location", location)
	resp.Write(c.Conn)
	c.Close()
	c.firstBuf = nil
	return true
}

// Read implements the net.Conn Read method with automatic HTTPS redirection.
// On the first read, it checks if the request is HTTP and redirects to HTTPS if so.
// Subsequent reads work normally.
func (c *AutoHttpsConn) Read(buf []byte) (int, error) {
	c.readRequestOnce.Do(func() {
		c.readRequest()
	})

	if c.firstBuf != nil {
		n := copy(buf, c.firstBuf[c.bufStart:])
		c.bufStart += n
		if c.bufStart >= len(c.firstBuf) {
			c.firstBuf = nil
		}
		return n, nil
	}

	return c.Conn.Read(buf)
}
