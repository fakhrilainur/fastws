package fastws

import (
	"bufio"
	"bytes"
	"compress/flate"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// --- Pure stdlib test WS server helpers (zero external deps!) ---

func testEncodeServerFrame(opcode byte, fin bool, payload []byte) []byte {
	var hdr [10]byte
	hdr[0] = opcode
	if fin {
		hdr[0] |= 0x80
	}
	n := len(payload)
	var hdrLen int
	switch {
	case n < 126:
		hdr[1] = byte(n)
		hdrLen = 2
	case n <= 65535:
		hdr[1] = 126
		binary.BigEndian.PutUint16(hdr[2:4], uint16(n))
		hdrLen = 4
	default:
		hdr[1] = 127
		binary.BigEndian.PutUint64(hdr[2:10], uint64(n))
		hdrLen = 10
	}
	out := make([]byte, hdrLen+n)
	copy(out, hdr[:hdrLen])
	copy(out[hdrLen:], payload)
	return out
}

func testUpgradeConn(conn net.Conn, extraHeaders string, pipelined []byte) error {
	br := bufio.NewReader(conn)
	req, err := http.ReadRequest(br)
	if err != nil {
		return err
	}
	accept := computeAcceptKey(req.Header.Get("Sec-WebSocket-Key"))
	resp := fmt.Sprintf("HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: %s\r\n%s\r\n", accept, extraHeaders)
	out := []byte(resp)
	if len(pipelined) > 0 {
		out = append(out, pipelined...)
	}
	return writeFull(conn, out)
}

func testReadClientFrame(r io.Reader) (opcode Opcode, payload []byte, err error) {
	var hdr [2]byte
	if _, err = io.ReadFull(r, hdr[:]); err != nil {
		return 0, nil, err
	}
	opcode = Opcode(hdr[0] & 0x0f)
	masked := hdr[1]&0x80 != 0
	length := uint64(hdr[1] & 0x7f)
	switch length {
	case 126:
		var ext [2]byte
		if _, err = io.ReadFull(r, ext[:]); err != nil {
			return 0, nil, err
		}
		length = uint64(binary.BigEndian.Uint16(ext[:]))
	case 127:
		var ext [8]byte
		if _, err = io.ReadFull(r, ext[:]); err != nil {
			return 0, nil, err
		}
		length = binary.BigEndian.Uint64(ext[:])
	}
	var mask [4]byte
	if masked {
		if _, err = io.ReadFull(r, mask[:]); err != nil {
			return 0, nil, err
		}
	}
	payload = make([]byte, length)
	if _, err = io.ReadFull(r, payload); err != nil {
		return 0, nil, err
	}
	if masked {
		maskBytes(payload, mask)
	}
	return opcode, payload, nil
}

func startTestServer(t *testing.T, handler func(conn net.Conn)) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				handler(conn)
			}(c)
		}
	}()
	return "ws://" + ln.Addr().String()
}

// --- Tests ---

func TestTextBinaryAndPipelinedFrameAfter101(t *testing.T) {
	first := []byte(`{"s":"BTCUSDT","b":"96543.20","a":"96543.30"}`)
	second := []byte{0xde, 0xad, 0xbe, 0xef}

	urlStr := startTestServer(t, func(c net.Conn) {
		pipelined := testEncodeServerFrame(byte(OpcodeText), true, first)
		if err := testUpgradeConn(c, "", pipelined); err != nil {
			return
		}
		_, _ = c.Write(testEncodeServerFrame(byte(OpcodeBinary), true, second))
		time.Sleep(100 * time.Millisecond)
	})

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()

	type msg struct {
		op   Opcode
		data []byte
	}
	var got []msg
	cl := New(Config{
		URL: urlStr,
		OnMessage: func(op Opcode, p []byte) bool {
			got = append(got, msg{op: op, data: bytes.Clone(p)})
			return len(got) < 2
		},
	})
	if err := cl.Run(ctx); err != nil {
		t.Fatalf("Run failed: %v", err)
	}
	if len(got) != 2 || got[0].op != OpcodeText || !bytes.Equal(got[0].data, first) ||
		got[1].op != OpcodeBinary || !bytes.Equal(got[1].data, second) {
		t.Fatalf("unexpected messages: %+v", got)
	}
}

func TestFragmentedWithInterleavedPingAndPong(t *testing.T) {
	full := []byte(`{"u":400900217,"s":"BTCUSDT","b":"96543.20","a":"96543.30"}`)
	var gotPong atomic.Bool

	urlStr := startTestServer(t, func(c net.Conn) {
		if err := testUpgradeConn(c, "", nil); err != nil {
			return
		}
		go func() {
			for {
				op, p, err := testReadClientFrame(c)
				if err != nil {
					return
				}
				if op == OpcodePong && string(p) == "hb-mid" {
					gotPong.Store(true)
				}
			}
		}()

		_, _ = c.Write(testEncodeServerFrame(byte(OpcodeText), false, full[:20]))
		_, _ = c.Write(testEncodeServerFrame(byte(OpcodePing), true, []byte("hb-mid")))
		_, _ = c.Write(testEncodeServerFrame(byte(OpcodePong), true, []byte("rtt-42")))
		_, _ = c.Write(testEncodeServerFrame(byte(OpcodeContinuation), false, full[20:40]))
		_, _ = c.Write(testEncodeServerFrame(byte(OpcodeContinuation), true, full[40:]))
		time.Sleep(150 * time.Millisecond)
	})

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()

	var reassembled []byte
	var pongSeen string
	cl := New(Config{
		URL: urlStr,
		OnPong: func(p []byte) {
			pongSeen = string(p)
		},
		OnMessage: func(op Opcode, p []byte) bool {
			if op != OpcodeText {
				t.Errorf("expected OpcodeText, got %d", op)
			}
			reassembled = bytes.Clone(p)
			return false
		},
	})
	if err := cl.Run(ctx); err != nil {
		t.Fatalf("Run failed: %v", err)
	}
	time.Sleep(50 * time.Millisecond)
	if !bytes.Equal(reassembled, full) {
		t.Fatalf("reassembled mismatch: got %q want %q", reassembled, full)
	}
	if !gotPong.Load() {
		t.Fatal("server did not receive Pong for mid-fragment Ping")
	}
	if pongSeen != "rtt-42" {
		t.Fatalf("OnPong mismatch: got %q", pongSeen)
	}
}

func TestOversizedSingleAndFragmentedPreAllocLimit(t *testing.T) {
	const limit = 64 << 10

	t.Run("single-2MiB", func(t *testing.T) {
		oversized := testEncodeServerFrame(byte(OpcodeText), true, bytes.Repeat([]byte("A"), 2<<20))
		urlStr := startTestServer(t, func(c net.Conn) {
			if err := testUpgradeConn(c, "", nil); err != nil {
				return
			}
			_, _ = c.Write(oversized)
			time.Sleep(100 * time.Millisecond)
		})

		runtime.GC()
		var before, after runtime.MemStats
		runtime.ReadMemStats(&before)

		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		cl := New(Config{URL: urlStr, ReadLimit: limit})
		err := cl.Run(ctx)
		runtime.ReadMemStats(&after)

		if !errors.Is(err, ErrMessageTooLarge) {
			t.Fatalf("expected ErrMessageTooLarge, got %v", err)
		}
		alloc := after.TotalAlloc - before.TotalAlloc
		if alloc > 512<<10 {
			t.Fatalf("allocated too much before rejecting 2MiB frame: %d B", alloc)
		}
	})

	t.Run("fragmented-48KiB+48KiB", func(t *testing.T) {
		f1 := testEncodeServerFrame(byte(OpcodeText), false, bytes.Repeat([]byte("A"), 48<<10))
		f2 := testEncodeServerFrame(byte(OpcodeContinuation), true, bytes.Repeat([]byte("B"), 48<<10))
		urlStr := startTestServer(t, func(c net.Conn) {
			if err := testUpgradeConn(c, "", nil); err != nil {
				return
			}
			_, _ = c.Write(f1)
			_, _ = c.Write(f2)
			time.Sleep(100 * time.Millisecond)
		})

		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		cl := New(Config{URL: urlStr, ReadLimit: limit})
		err := cl.Run(ctx)
		if !errors.Is(err, ErrMessageTooLarge) {
			t.Fatalf("expected ErrMessageTooLarge for fragmented msg, got %v", err)
		}
	})
}

func TestLargePayloadExceedingReadBuffer(t *testing.T) {
	// 48 KiB message read using only an 8 KiB ReadBufferSize (within 64 KiB ReadLimit)
	big := bytes.Repeat([]byte("0123456789abcdef"), 3072) // 49,152 bytes
	urlStr := startTestServer(t, func(c net.Conn) {
		if err := testUpgradeConn(c, "", nil); err != nil {
			return
		}
		_, _ = c.Write(testEncodeServerFrame(byte(OpcodeText), true, big))
		time.Sleep(100 * time.Millisecond)
	})

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	var got []byte
	cl := New(Config{
		URL:            urlStr,
		ReadBufferSize: 8 << 10,
		ReadLimit:      64 << 10,
		OnMessage: func(_ Opcode, p []byte) bool {
			got = bytes.Clone(p)
			return false
		},
	})
	if err := cl.Run(ctx); err != nil {
		t.Fatalf("large payload failed: %v", err)
	}
	if !bytes.Equal(got, big) {
		t.Fatalf("large payload mismatch: got len %d want %d", len(got), len(big))
	}
}

func TestDeflateNoContextTakeoverAndZipBomb(t *testing.T) {
	compress := func(plain []byte) []byte {
		var buf bytes.Buffer
		w, _ := flate.NewWriter(&buf, flate.BestCompression)
		_, _ = w.Write(plain)
		_ = w.Flush()
		_ = w.Close()
		b := buf.Bytes()
		return bytes.TrimSuffix(b, []byte{0x00, 0x00, 0xff, 0xff})
	}

	plain := []byte(strings.Repeat(`{"price":"96543.20","size":"1.2500"},`, 60))
	compressed := compress(plain)
	zipBomb := compress(make([]byte, 10<<20)) // 10 MiB zeros -> ~10 KB wire frame

	urlStr := startTestServer(t, func(c net.Conn) {
		ext := "Sec-WebSocket-Extensions: permessage-deflate; server_no_context_takeover; client_no_context_takeover\r\n"
		if err := testUpgradeConn(c, ext, nil); err != nil {
			return
		}
		_, _ = c.Write(testEncodeServerFrame(0x40|byte(OpcodeText), true, compressed))
		_, _ = c.Write(testEncodeServerFrame(0x40|byte(OpcodeText), true, zipBomb))
		time.Sleep(100 * time.Millisecond)
	})

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()

	var gotFirst bool
	cl := New(Config{
		URL:           urlStr,
		ReadLimit:     64 << 10,
		EnableDeflate: true,
		OnMessage: func(_ Opcode, p []byte) bool {
			if bytes.Equal(p, plain) {
				gotFirst = true
				return true
			}
			t.Errorf("unexpected decompressed frame len=%d", len(p))
			return false
		},
	})
	err := cl.Run(ctx)
	if !gotFirst {
		t.Fatalf("did not receive decompressed message: err=%v", err)
	}
	if !errors.Is(err, ErrMessageTooLarge) {
		t.Fatalf("expected ErrMessageTooLarge on zip-bomb, got %v", err)
	}
}

func TestDeflateServerContextTakeoverSlidingWindow(t *testing.T) {
	// Server responds with permessage-deflate WITHOUT server_no_context_takeover,
	// meaning message #2 compresses using message #1 as a sliding-window dictionary!
	msg1 := []byte(`{"channel":"order_book:1","bids":[["96543.10","2.5"],["96543.00","4.1"]],"asks":[["96543.20","1.8"]]}`)
	msg2 := []byte(`{"channel":"order_book:1","bids":[["96543.10","2.7"],["96543.00","4.1"]],"asks":[["96543.20","1.9"]]}`)

	var wireBuf bytes.Buffer
	fw, err := flate.NewWriter(&wireBuf, flate.DefaultCompression)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = fw.Write(msg1)
	_ = fw.Flush()
	c1 := bytes.Clone(bytes.TrimSuffix(wireBuf.Bytes(), []byte{0x00, 0x00, 0xff, 0xff}))
	wireBuf.Reset()

	// Compress msg2 reusing the SAME flate.Writer state (context takeover!)
	_, _ = fw.Write(msg2)
	_ = fw.Flush()
	c2 := bytes.Clone(bytes.TrimSuffix(wireBuf.Bytes(), []byte{0x00, 0x00, 0xff, 0xff}))
	_ = fw.Close()

	urlStr := startTestServer(t, func(c net.Conn) {
		ext := "Sec-WebSocket-Extensions: permessage-deflate\r\n" // NO server_no_context_takeover!
		if err := testUpgradeConn(c, ext, nil); err != nil {
			return
		}
		_, _ = c.Write(testEncodeServerFrame(0x40|byte(OpcodeText), true, c1))
		_, _ = c.Write(testEncodeServerFrame(0x40|byte(OpcodeText), true, c2))
		time.Sleep(100 * time.Millisecond)
	})

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()

	var got [][]byte
	cl := New(Config{
		URL:           urlStr,
		EnableDeflate: true,
		OnMessage: func(_ Opcode, p []byte) bool {
			got = append(got, bytes.Clone(p))
			return len(got) < 2
		},
	})
	if err := cl.Run(ctx); err != nil {
		t.Fatalf("context takeover failed: %v", err)
	}
	if len(got) != 2 || !bytes.Equal(got[0], msg1) || !bytes.Equal(got[1], msg2) {
		t.Fatalf("context takeover mismatch: got %q / %q", got[0], got[1])
	}
}

func TestProtocolViolationsAndUTF8(t *testing.T) {
	cases := []struct {
		name      string
		frame     []byte
		checkUTF8 bool
		wantErr   error
	}{
		{"server-masked-frame", []byte{0x81, 0x82, 1, 2, 3, 4, 'a', 'b'}, false, ErrProtocol},
		{"fragmented-ping", testEncodeServerFrame(byte(OpcodePing), false, []byte("hi")), false, ErrProtocol},
		{"ping-over-125B", testEncodeServerFrame(byte(OpcodePing), true, bytes.Repeat([]byte("x"), 126)), false, ErrProtocol},
		{"unexpected-continuation", testEncodeServerFrame(byte(OpcodeContinuation), true, []byte("orphan")), false, ErrProtocol},
		{"invalid-close-code-1005", testEncodeServerFrame(byte(OpcodeClose), true, []byte{0x03, 0xed}), false, ErrProtocol},
		{"invalid-utf8-text", testEncodeServerFrame(byte(OpcodeText), true, []byte{0xff, 0xfe, 0xfd}), true, ErrInvalidUTF8},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			urlStr := startTestServer(t, func(c net.Conn) {
				if err := testUpgradeConn(c, "", nil); err != nil {
					return
				}
				_, _ = c.Write(tc.frame)
				time.Sleep(100 * time.Millisecond)
			})
			ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
			defer cancel()
			cl := New(Config{URL: urlStr, CheckUTF8: tc.checkUTF8})
			err := cl.Run(ctx)
			if !errors.Is(err, tc.wantErr) {
				t.Fatalf("%s: got %v, want %v", tc.name, err, tc.wantErr)
			}
		})
	}
}

func TestHandshake429PreservesRetryAfter(t *testing.T) {
	urlStr := startTestServer(t, func(c net.Conn) {
		br := bufio.NewReader(c)
		_, _ = http.ReadRequest(br)
		_, _ = c.Write([]byte("HTTP/1.1 429 Too Many Requests\r\nRetry-After: 5\r\nContent-Length: 0\r\n\r\n"))
	})

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	cl := New(Config{URL: urlStr})
	err := cl.Run(ctx)
	var hsErr *HandshakeError
	if !errors.As(err, &hsErr) {
		t.Fatalf("expected *HandshakeError, got %v", err)
	}
	if hsErr.StatusCode != 429 || hsErr.Header.Get("Retry-After") != "5" {
		t.Fatalf("unexpected HandshakeError: code=%d retry-after=%q", hsErr.StatusCode, hsErr.Header.Get("Retry-After"))
	}
}

func TestDialContextCancelStalledHandshake(t *testing.T) {
	urlStr := startTestServer(t, func(c net.Conn) {
		time.Sleep(3 * time.Second) // stall handshake
	})

	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()

	start := time.Now()
	cl := New(Config{URL: urlStr, DialTimeout: 5 * time.Second})
	err := cl.Run(ctx)
	elapsed := time.Since(start)
	if err == nil {
		t.Fatal("expected error on canceled dial")
	}
	if elapsed > 400*time.Millisecond {
		t.Fatalf("dial did not respect parent context cancel: %v", elapsed)
	}
}

func TestSharedTLSConfigConcurrentDialsRace(t *testing.T) {
	// Generate a self-signed cert in memory (pure stdlib)
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "127.0.0.1"},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatal(err)
	}
	cert := tls.Certificate{Certificate: [][]byte{der}, PrivateKey: priv}
	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{cert}})
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				if err := testUpgradeConn(conn, "", nil); err != nil {
					return
				}
				_, _ = conn.Write(testEncodeServerFrame(byte(OpcodeText), true, []byte("ok")))
				time.Sleep(100 * time.Millisecond)
			}(c)
		}
	}()

	// Share ONE *tls.Config across 8 concurrent WSS dials (triggers data race in gws!)
	sharedTLS := &tls.Config{InsecureSkipVerify: true}
	urlStr := "wss://" + ln.Addr().String()

	var wg sync.WaitGroup
	errCh := make(chan error, 8)
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			defer cancel()
			cl := New(Config{
				URL:       urlStr,
				TLSConfig: sharedTLS,
				OnMessage: func(_ Opcode, _ []byte) bool { return false },
			})
			if err := cl.Run(ctx); err != nil {
				errCh <- err
			}
		}()
	}
	wg.Wait()
	close(errCh)
	for err := range errCh {
		t.Fatalf("concurrent WSS dial failed: %v", err)
	}
	if sharedTLS.ServerName != "" {
		t.Fatalf("shared tls.Config was mutated: ServerName=%q", sharedTLS.ServerName)
	}
}

func TestHalfOpenDeadPeerDetection(t *testing.T) {
	tick := testEncodeServerFrame(byte(OpcodeText), true, []byte(`{"b":"100"}`))
	urlStr := startTestServer(t, func(c net.Conn) {
		if err := testUpgradeConn(c, "", nil); err != nil {
			return
		}
		for i := 0; i < 3; i++ {
			_, _ = c.Write(tick)
		}
		time.Sleep(2 * time.Second) // silently stall
	})

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()

	var lastTick time.Time
	cl := New(Config{
		URL:         urlStr,
		IdleTimeout: 200 * time.Millisecond,
		OnMessage: func(_ Opcode, _ []byte) bool {
			lastTick = time.Now()
			return true
		},
	})
	err := cl.Run(ctx)
	if err == nil {
		t.Fatal("expected idle timeout error")
	}
	elapsed := time.Since(lastTick)
	if elapsed < 150*time.Millisecond || elapsed > 500*time.Millisecond {
		t.Fatalf("unexpected dead-peer detection time: %v", elapsed)
	}
}

func TestRunManagedReconnectResubscribeAndConcurrentWritesRace(t *testing.T) {
	tick := testEncodeServerFrame(byte(OpcodeText), true, []byte(`{"s":"BTCUSDT","b":"96543.2"}`))
	ping := testEncodeServerFrame(byte(OpcodePing), true, []byte("p1"))

	var connNum, subs, appPings atomic.Int64
	urlStr := startTestServer(t, func(c net.Conn) {
		if err := testUpgradeConn(c, "", nil); err != nil {
			return
		}
		id := connNum.Add(1)
		go func() {
			for {
				op, p, err := testReadClientFrame(c)
				if err != nil {
					return
				}
				if op == OpcodeText {
					if bytes.Contains(p, []byte("subscribe")) {
						subs.Add(1)
					} else if bytes.Contains(p, []byte(`"ping"`)) {
						appPings.Add(1)
					}
				}
			}
		}()

		for i := 0; i < 20; i++ {
			if i == 10 {
				_, _ = c.Write(ping)
			}
			if _, err := c.Write(tick); err != nil {
				return
			}
			time.Sleep(2 * time.Millisecond)
		}
		if id <= 2 {
			return // drop connection twice to test auto-reconnect
		}
		for i := 0; i < 60; i++ {
			if _, err := c.Write(tick); err != nil {
				return
			}
			time.Sleep(2 * time.Millisecond)
		}
	})

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	var received atomic.Int64
	cl := New(Config{
		URL:              urlStr,
		IdleTimeout:      2 * time.Second,
		PingInterval:     20 * time.Millisecond,
		BackoffMin:       15 * time.Millisecond,
		BackoffMax:       60 * time.Millisecond,
		StrictMaskRandom: true,
		AppPing: func(_ context.Context, c *Conn) error {
			return c.WriteJSON(map[string]string{"type": "ping"})
		},
		OnConnected: func(_ context.Context, c *Conn) error {
			go func() { _ = c.WriteJSON(map[string]string{"type": "subscribe", "ch": "depth"}) }()
			return c.WriteJSON(map[string]string{"type": "subscribe", "ch": "bookTicker"})
		},
		OnMessage: func(_ Opcode, _ []byte) bool {
			return received.Add(1) < 60
		},
	})
	if err := cl.RunManaged(ctx); err != nil {
		t.Fatalf("RunManaged failed: %v", err)
	}
	if cl.Stats.Reconnects.Load() < 2 {
		t.Fatalf("expected >= 2 reconnects, got %d", cl.Stats.Reconnects.Load())
	}
	if subs.Load() < 3 {
		t.Fatalf("expected resubscribe on reconnect, got %d", subs.Load())
	}
	if appPings.Load() < 1 {
		t.Fatalf("expected app-level pings, got %d", appPings.Load())
	}
	if cl.Stats.MessagesRead.Load() < 60 {
		t.Fatalf("expected >= 60 messages in Stats, got %d", cl.Stats.MessagesRead.Load())
	}
}

func TestCancelZeroGoroutineLeak(t *testing.T) {
	batch := bytes.Repeat(testEncodeServerFrame(byte(OpcodeText), true, []byte(`{"b":"1"}`)), 16)
	urlStr := startTestServer(t, func(c net.Conn) {
		if err := testUpgradeConn(c, "", nil); err != nil {
			return
		}
		for {
			if _, err := c.Write(batch); err != nil {
				return
			}
		}
	})

	runtime.GC()
	time.Sleep(50 * time.Millisecond)
	baseG := runtime.NumGoroutine()

	for i := 0; i < 10; i++ {
		ctx, cancel := context.WithCancel(context.Background())
		var seen int
		cl := New(Config{
			URL:          urlStr,
			PingInterval: 50 * time.Millisecond,
			OnMessage: func(_ Opcode, _ []byte) bool {
				seen++
				if seen == 50 {
					cancel()
				}
				return true
			},
		})
		_ = cl.Run(ctx)
		cancel()
	}

	time.Sleep(150 * time.Millisecond)
	runtime.GC()
	if delta := runtime.NumGoroutine() - baseG; delta > 1 {
		t.Fatalf("goroutine leak detected: delta=%d", delta)
	}
}
