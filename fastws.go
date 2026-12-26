// Package fastws provides a zero-dependency, zero-copy, RFC 6455 & RFC 7692
// compliant resilient WebSocket client designed for near-real-time (NRT)
// market data streams.
package fastws

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	mrand "math/rand/v2"
	"net"
	"net/http"
	"sync"
	"sync/atomic"
	"time"
)

const (
	DefaultReadLimit      = 64 << 10 // 64 KiB
	DefaultReadBufferSize = 32 << 10 // 32 KiB
	DefaultDialTimeout    = 10 * time.Second
	DefaultWriteTimeout   = 5 * time.Second
	DefaultBackoffMin     = 200 * time.Millisecond
	DefaultBackoffMax     = 30 * time.Second
	DefaultStableDuration = 30 * time.Second
)

// Opcode represents an RFC 6455 WebSocket frame opcode.
type Opcode uint8

const (
	OpcodeContinuation Opcode = 0x0
	OpcodeText         Opcode = 0x1
	OpcodeBinary       Opcode = 0x2
	OpcodeClose        Opcode = 0x8
	OpcodePing         Opcode = 0x9
	OpcodePong         Opcode = 0xA
)

var (
	ErrMessageTooLarge = errors.New("fastws: message exceeds read limit")
	ErrProtocol        = errors.New("fastws: protocol violation")
	ErrInvalidUTF8     = errors.New("fastws: invalid utf-8 in text/close frame")
	ErrClosed          = errors.New("fastws: connection closed")
)

// HandshakeError is returned when the server rejects the WebSocket HTTP upgrade
// (for example, HTTP 429 Too Many Requests with a Retry-After header).
type HandshakeError struct {
	StatusCode int
	Header     http.Header
}

func (e *HandshakeError) Error() string {
	return fmt.Sprintf("fastws: handshake failed with HTTP %d", e.StatusCode)
}

// CloseError is returned when the peer sends an RFC 6455 Close frame.
type CloseError struct {
	Code   uint16
	Reason string
}

func (e *CloseError) Error() string {
	return fmt.Sprintf("fastws: peer closed connection (code=%d reason=%q)", e.Code, e.Reason)
}

// Config configures a single-session or managed auto-reconnecting fastws Client.
type Config struct {
	URL     string
	Headers http.Header

	// Transport & safety limits
	ReadLimit        int64         // enforced BEFORE payload allocation (single, fragmented, and decompressed)
	ReadBufferSize   int           // default 32 KiB; use 16 KiB for high connection density, 64 KiB for max burst
	DialTimeout      time.Duration // default 10s
	WriteTimeout     time.Duration // default 5s
	IdleTimeout      time.Duration // read deadline refreshed on kernel reads; 0 disables
	TLSConfig        *tls.Config   // always cloned before setting ServerName (safe to share across clients)
	NetDial          func(ctx context.Context, network, addr string) (net.Conn, error)
	EnableDeflate    bool // RFC 7692 permessage-deflate (supports both no_context_takeover and sliding window)
	CheckUTF8        bool // validate UTF-8 on text/close frames (false by default; JSON parsers already validate)
	StrictMaskRandom bool // use crypto/rand per outgoing frame instead of crypto-seeded SplitMix64 (for untrusted ws:// proxies)

	// Dual heartbeat: RFC 6455 Ping and/or app-level JSON Ping (e.g. Lighter/Bybit/OKX)
	PingInterval time.Duration
	AppPing      func(ctx context.Context, c *Conn) error

	// Managed reconnect settings (used by RunManaged)
	BackoffMin     time.Duration // default 200ms
	BackoffMax     time.Duration // default 30s
	StableDuration time.Duration // default 30s; session duration required to reset backoff to BackoffMin

	// Lifecycle hooks
	// OnConnected runs after dial/upgrade succeeds (including every reconnect) before reading.
	// Send initial SUBSCRIBE frames here. Returning an error aborts the session.
	OnConnected func(ctx context.Context, c *Conn) error

	// OnMessage runs inline on the reader loop with a zero-copy slice into the read buffer.
	// Do NOT retain payload after OnMessage returns; parse inline or copy with bytes.Clone.
	// Return false to stop the session cleanly.
	OnMessage func(opcode Opcode, payload []byte) bool

	// OnPong runs when an RFC 6455 Pong frame is received (optional, useful for RTT metrics).
	OnPong func(payload []byte)

	// OnDisconnect runs when a session terminates (optional).
	OnDisconnect func(err error)
}

func (c *Config) normalize() {
	if c.ReadLimit <= 0 {
		c.ReadLimit = DefaultReadLimit
	}
	if c.ReadBufferSize <= 0 {
		c.ReadBufferSize = DefaultReadBufferSize
	}
	if c.ReadBufferSize < 4096 {
		c.ReadBufferSize = 4096
	}
	if c.DialTimeout <= 0 {
		c.DialTimeout = DefaultDialTimeout
	}
	if c.WriteTimeout <= 0 {
		c.WriteTimeout = DefaultWriteTimeout
	}
	if c.BackoffMin <= 0 {
		c.BackoffMin = DefaultBackoffMin
	}
	if c.BackoffMax <= 0 {
		c.BackoffMax = DefaultBackoffMax
	}
	if c.StableDuration <= 0 {
		c.StableDuration = DefaultStableDuration
	}
}

// Stats holds lock-free operational counters for a Client.
type Stats struct {
	Connected    atomic.Bool
	Connects     atomic.Uint64
	Reconnects   atomic.Uint64
	MessagesRead atomic.Uint64
	BytesRead    atomic.Uint64
	Writes       atomic.Uint64
	WriteErrors  atomic.Uint64
	LastMsgUnix  atomic.Int64 // UnixNano of last received read batch
}

// Client manages single-session or auto-reconnecting WebSocket lifecycles.
type Client struct {
	cfg   Config
	Stats Stats
}

// New creates a new Client with normalized defaults.
func New(cfg Config) *Client {
	cfg.normalize()
	return &Client{cfg: cfg}
}

// Run executes a single WebSocket session inline on the calling goroutine
// (0 extra goroutines when PingInterval == 0). Use Run when an outer supervisor
// or multiplexer owns reconnects.
func (cl *Client) Run(ctx context.Context) error {
	if ctx.Err() != nil {
		return ctx.Err()
	}
	if cl.cfg.URL == "" {
		return errors.New("fastws: URL is required")
	}

	hs, err := cl.dialAndUpgrade(ctx)
	if err != nil {
		return err
	}
	conn := newConn(hs.conn, cl.cfg.WriteTimeout, cl.cfg.StrictMaskRandom, &cl.Stats)
	defer conn.Close()

	sessionCtx, sessionCancel := context.WithCancel(ctx)
	defer sessionCancel()

	stop := context.AfterFunc(sessionCtx, func() {
		_ = conn.Close()
	})
	defer stop()

	cl.Stats.Connects.Add(1)
	cl.Stats.Connected.Store(true)
	defer cl.Stats.Connected.Store(false)

	if cl.cfg.OnConnected != nil {
		if err := cl.cfg.OnConnected(sessionCtx, conn); err != nil {
			_ = conn.Close()
			return err
		}
	}

	var hbWG sync.WaitGroup
	if cl.cfg.PingInterval > 0 {
		hbWG.Add(1)
		go func() {
			defer hbWG.Done()
			ticker := time.NewTicker(cl.cfg.PingInterval)
			defer ticker.Stop()
			for {
				select {
				case <-sessionCtx.Done():
					return
				case <-ticker.C:
					var pingErr error
					if cl.cfg.AppPing != nil {
						pingErr = cl.cfg.AppPing(sessionCtx, conn)
					} else {
						pingErr = conn.WritePing(nil)
					}
					if pingErr != nil {
						_ = conn.Close()
						return
					}
				}
			}
		}()
	}

	err = cl.readLoop(conn, hs)
	sessionCancel()
	hbWG.Wait()

	if cl.cfg.OnDisconnect != nil {
		cl.cfg.OnDisconnect(err)
	}
	if ctx.Err() != nil {
		return ctx.Err()
	}
	return err
}

// RunManaged runs an auto-reconnecting loop with jittered exponential backoff,
// automatic OnConnected resubscription, and backoff reset after StableDuration.
func (cl *Client) RunManaged(ctx context.Context) error {
	backoff := cl.cfg.BackoffMin
	attempt := 0
	for {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if attempt > 0 {
			cl.Stats.Reconnects.Add(1)
		}
		attempt++

		started := time.Now()
		err := cl.Run(ctx)
		if ctx.Err() != nil {
			return ctx.Err()
		}
		// Clean voluntary stop (OnMessage returned false).
		if err == nil {
			return nil
		}

		if time.Since(started) >= cl.cfg.StableDuration {
			backoff = cl.cfg.BackoffMin
		}

		jitter := 0.8 + mrand.Float64()*0.4
		wait := time.Duration(float64(backoff) * jitter)
		timer := time.NewTimer(wait)
		select {
		case <-ctx.Done():
			timer.Stop()
			return ctx.Err()
		case <-timer.C:
		}

		backoff *= 2
		if backoff > cl.cfg.BackoffMax {
			backoff = cl.cfg.BackoffMax
		}
	}
}
