package fastws

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha1"
	"crypto/tls"
	"encoding/base64"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
)

const wsMagicGUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"

type handshakeResult struct {
	conn             net.Conn
	initial          []byte // frames pipelined by the server right after HTTP 101
	deflateActive    bool
	serverTakeover   bool // true if server uses RFC 7692 sliding window dictionary
	serverWindowSize int  // sliding window size in bytes (up to 32 KiB)
}

// dialAndUpgrade performs a fully context-cancelable TCP + TLS + HTTP/1.1 Upgrade.
func (cl *Client) dialAndUpgrade(ctx context.Context) (handshakeResult, error) {
	u, err := url.Parse(cl.cfg.URL)
	if err != nil {
		return handshakeResult{}, err
	}
	if u.Scheme != "ws" && u.Scheme != "wss" {
		return handshakeResult{}, fmt.Errorf("fastws: unsupported scheme %q", u.Scheme)
	}

	dialCtx, dialCancel := context.WithTimeout(ctx, cl.cfg.DialTimeout)
	defer dialCancel()

	host := u.Hostname()
	port := u.Port()
	if port == "" {
		if u.Scheme == "wss" {
			port = "443"
		} else {
			port = "80"
		}
	}
	addr := net.JoinHostPort(host, port)

	var rawConn net.Conn
	if cl.cfg.NetDial != nil {
		rawConn, err = cl.cfg.NetDial(dialCtx, "tcp", addr)
	} else {
		nd := &net.Dialer{Timeout: cl.cfg.DialTimeout, KeepAlive: 30 * time.Second}
		rawConn, err = nd.DialContext(dialCtx, "tcp", addr)
	}
	if err != nil {
		return handshakeResult{}, err
	}

	if tc, ok := rawConn.(*net.TCPConn); ok {
		_ = tc.SetNoDelay(true)
	}

	// Ensure context cancellation aborts TLS handshake and HTTP upgrade immediately.
	stopDial := context.AfterFunc(dialCtx, func() { _ = rawConn.Close() })
	defer stopDial()

	if u.Scheme == "wss" {
		var tlsCfg *tls.Config
		if cl.cfg.TLSConfig != nil {
			tlsCfg = cl.cfg.TLSConfig.Clone() // never mutate caller's shared tls.Config
		} else {
			tlsCfg = &tls.Config{MinVersion: tls.VersionTLS12}
		}
		if tlsCfg.ServerName == "" {
			tlsCfg.ServerName = host
		}
		tlsConn := tls.Client(rawConn, tlsCfg)
		if err = tlsConn.HandshakeContext(dialCtx); err != nil {
			_ = rawConn.Close()
			return handshakeResult{}, err
		}
		rawConn = tlsConn
	}

	if dl, ok := dialCtx.Deadline(); ok {
		_ = rawConn.SetDeadline(dl)
	}

	var keyBytes [16]byte
	if _, err = rand.Read(keyBytes[:]); err != nil {
		_ = rawConn.Close()
		return handshakeResult{}, err
	}
	secKey := base64.StdEncoding.EncodeToString(keyBytes[:])

	reqURI := u.RequestURI()
	if reqURI == "" {
		reqURI = "/"
	}
	reqHost := u.Host
	var reqBuf bytes.Buffer
	fmt.Fprintf(&reqBuf, "GET %s HTTP/1.1\r\n", reqURI)
	if customHost := cl.cfg.Headers.Get("Host"); customHost != "" {
		reqHost = customHost
	}
	fmt.Fprintf(&reqBuf, "Host: %s\r\n", reqHost)
	reqBuf.WriteString("Upgrade: websocket\r\n")
	reqBuf.WriteString("Connection: Upgrade\r\n")
	fmt.Fprintf(&reqBuf, "Sec-WebSocket-Key: %s\r\n", secKey)
	reqBuf.WriteString("Sec-WebSocket-Version: 13\r\n")
	if cl.cfg.EnableDeflate {
		reqBuf.WriteString("Sec-WebSocket-Extensions: permessage-deflate; server_no_context_takeover; client_no_context_takeover\r\n")
	}
	for k, vals := range cl.cfg.Headers {
		if strings.EqualFold(k, "Host") || strings.EqualFold(k, "Upgrade") ||
			strings.EqualFold(k, "Connection") || strings.EqualFold(k, "Sec-WebSocket-Key") ||
			strings.EqualFold(k, "Sec-WebSocket-Version") {
			continue
		}
		for _, v := range vals {
			fmt.Fprintf(&reqBuf, "%s: %s\r\n", k, v)
		}
	}
	reqBuf.WriteString("\r\n")

	if err = writeFull(rawConn, reqBuf.Bytes()); err != nil {
		_ = rawConn.Close()
		return handshakeResult{}, err
	}

	br := bufio.NewReaderSize(rawConn, 4096)
	dummyReq := &http.Request{Method: http.MethodGet}
	resp, err := http.ReadResponse(br, dummyReq)
	if err != nil {
		_ = rawConn.Close()
		return handshakeResult{}, err
	}
	if resp.StatusCode != http.StatusSwitchingProtocols {
		_ = resp.Body.Close()
		_ = rawConn.Close()
		return handshakeResult{}, &HandshakeError{StatusCode: resp.StatusCode, Header: resp.Header}
	}
	if !headerContainsToken(resp.Header.Get("Connection"), "upgrade") ||
		!strings.EqualFold(strings.TrimSpace(resp.Header.Get("Upgrade")), "websocket") {
		_ = rawConn.Close()
		return handshakeResult{}, ErrProtocol
	}
	if resp.Header.Get("Sec-WebSocket-Accept") != computeAcceptKey(secKey) {
		_ = rawConn.Close()
		return handshakeResult{}, ErrProtocol
	}

	deflateActive, serverTakeover, serverWindowSize := parseDeflateExtension(
		cl.cfg.EnableDeflate,
		resp.Header.Get("Sec-WebSocket-Extensions"),
	)

	// Preserve any WS frames the server pipelined right after the 101 response.
	var initial []byte
	if n := br.Buffered(); n > 0 {
		initial = make([]byte, n)
		_, _ = io.ReadFull(br, initial)
	}

	_ = rawConn.SetDeadline(time.Time{})
	stopDial()
	if dialCtx.Err() != nil {
		_ = rawConn.Close()
		return handshakeResult{}, dialCtx.Err()
	}

	return handshakeResult{
		conn:             rawConn,
		initial:          initial,
		deflateActive:    deflateActive,
		serverTakeover:   serverTakeover,
		serverWindowSize: serverWindowSize,
	}, nil
}

func parseDeflateExtension(enabled bool, headerVal string) (active bool, serverTakeover bool, windowSize int) {
	if !enabled || headerVal == "" {
		return false, false, 0
	}
	lower := strings.ToLower(headerVal)
	if !strings.Contains(lower, "permessage-deflate") {
		return false, false, 0
	}
	active = true
	serverTakeover = true
	windowBits := 15
	for _, part := range strings.Split(lower, ";") {
		p := strings.TrimSpace(part)
		if p == "server_no_context_takeover" {
			serverTakeover = false
		} else if after, ok := strings.CutPrefix(p, "server_max_window_bits="); ok {
			if bits, err := strconv.Atoi(strings.Trim(after, `"`)); err == nil && bits >= 8 && bits <= 15 {
				windowBits = bits
			}
		}
	}
	return active, serverTakeover, 1 << windowBits
}

func computeAcceptKey(key string) string {
	h := sha1.New()
	h.Write([]byte(key))
	h.Write([]byte(wsMagicGUID))
	return base64.StdEncoding.EncodeToString(h.Sum(nil))
}

func headerContainsToken(headerVal, token string) bool {
	for _, part := range strings.Split(headerVal, ",") {
		if strings.EqualFold(strings.TrimSpace(part), token) {
			return true
		}
	}
	return false
}
