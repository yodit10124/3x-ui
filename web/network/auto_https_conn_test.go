package network

import (
	"io"
	"net"
	"strings"
	"testing"
	"time"
)

// sniff runs one AutoHttpsConn first-read against a raw request sent
// over net.Pipe and returns whatever the server side writes back
// (the redirect response, or nothing when it just closes).
func sniff(t *testing.T, request string) string {
	t.Helper()
	client, server := net.Pipe()
	defer client.Close()
	conn := NewAutoHttpsConn(server)

	go func() {
		_, _ = client.Write([]byte(request))
	}()
	go func() {
		// First read triggers the sniff; for a redirect the server
		// side then writes the response and closes.
		buf := make([]byte, 4096)
		for {
			if _, err := conn.Read(buf); err != nil {
				return
			}
		}
	}()

	_ = client.SetReadDeadline(time.Now().Add(5 * time.Second))
	out, _ := io.ReadAll(client)
	return string(out)
}

// TestAutoHTTPSRedirectDomain (L-22): with a web domain configured,
// only that Host is redirected (port preserved); a forged Host gets
// no redirect. With no domain configured, any Host redirects as
// before (IP access stays working).
func TestAutoHTTPSRedirectDomain(t *testing.T) {
	defer SetRedirectDomain("")

	SetRedirectDomain("panel.example.com")
	out := sniff(t, "GET /login HTTP/1.1\r\nHost: panel.example.com:8443\r\n\r\n")
	if !strings.Contains(out, "307") || !strings.Contains(out, "Location: https://panel.example.com:8443/login") {
		t.Fatalf("matching host: response %q, want 307 to https://panel.example.com:8443/login", out)
	}
	out = sniff(t, "GET /login HTTP/1.1\r\nHost: evil.example.net\r\n\r\n")
	if strings.Contains(out, "Location:") {
		t.Fatalf("forged host: response %q, want no redirect", out)
	}

	SetRedirectDomain("")
	out = sniff(t, "GET /login HTTP/1.1\r\nHost: 203.0.113.7:2053\r\n\r\n")
	if !strings.Contains(out, "Location: https://203.0.113.7:2053/login") {
		t.Fatalf("no domain configured: response %q, want redirect to the request host", out)
	}
}

// TestAutoHTTPSSniffPassthrough: non-HTTP first bytes (a TLS
// ClientHello starts 0x16 0x03) are handed to the next reader
// unchanged, not swallowed or redirected.
func TestAutoHTTPSSniffPassthrough(t *testing.T) {
	defer SetRedirectDomain("")
	SetRedirectDomain("panel.example.com")

	client, server := net.Pipe()
	defer client.Close()
	defer server.Close()
	conn := NewAutoHttpsConn(server)

	hello := []byte{0x16, 0x03, 0x01, 0x00, 0x80, 0x01, 0x00}
	go func() { _, _ = client.Write(hello) }()

	buf := make([]byte, 64)
	_ = server.SetReadDeadline(time.Now().Add(5 * time.Second))
	n, err := conn.Read(buf)
	if err != nil {
		t.Fatalf("read passthrough: %v", err)
	}
	if string(buf[:n]) != string(hello) {
		t.Fatalf("passthrough bytes %q, want %q", buf[:n], hello)
	}
}

// TestAutoHTTPSSniffTimeout (M-1): a client that connects and sends
// nothing must not block the first read forever; the sniff deadline
// releases it.
func TestAutoHTTPSSniffTimeout(t *testing.T) {
	orig := autoHTTPSReadTimeout
	autoHTTPSReadTimeout = 100 * time.Millisecond
	defer func() { autoHTTPSReadTimeout = orig }()

	client, server := net.Pipe()
	defer client.Close()
	defer server.Close()
	conn := NewAutoHttpsConn(server)

	done := make(chan struct{})
	go func() {
		defer close(done)
		buf := make([]byte, 64)
		// First Read runs the sniff (times out, returns no data);
		// the point is it returns at all instead of hanging.
		_, _ = conn.Read(buf)
	}()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("first read still blocked after sniff timeout")
	}
}
