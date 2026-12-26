# fastws

A **zero-dependency**, **zero-copy**, RFC 6455 & RFC 7692 compliant resilient WebSocket client for Go (`1.27.5+`), built for near-real-time (NRT) market data feeds such as Binance, Lighter, Bybit, and OKX.

## Highlights

- **Zero external dependencies, zero `unsafe`:** pure Go standard library (`encoding/json/v2`, `compress/flate`, `crypto/tls`).
- **Zero-copy, 0 alloc/op hot path:** unfragmented frames fitting in the read buffer are sliced directly without `memcpy`, `sync.Pool`, or heap escapes.
- **0 extra goroutines** on single-session reads (`Run` executes inline; `PingInterval > 0` adds at most 1 heartbeat goroutine).
- **Pre-allocation DoS bounds (`ReadLimit`):** enforced at the frame header for single frames, cumulative fragmented messages, and `permessage-deflate` decompressed output (zip-bomb safe).
- **Full RFC 6455 & RFC 7692 compliance:** handles pipelined frames after HTTP `101`, mid-fragment control frames (auto-Pong), close-code validation, optional UTF-8 checks, and `permessage-deflate` (both `server_no_context_takeover` and sliding-window `server_context_takeover`).
- **Context-first & race-free:** cancels immediately during stalled TCP/TLS/HTTP upgrades, clones shared `*tls.Config`, serializes all concurrent writes (`WriteText`, `WriteBinary`, `WriteJSON`, `WritePing`, `WritePong`, `WriteClose`), and returns structured `*HandshakeError` (including HTTP 429 `Retry-After`).
- **Two operating modes:**
  - `Client.Run(ctx)`: single-session mode for services/multiplexers that own reconnects.
  - `Client.RunManaged(ctx)`: auto-reconnect with jittered exponential backoff, `StableDuration` reset, `OnConnected` auto-resubscribe, and dual heartbeat (RFC 6455 Ping or app-level JSON Ping).

## Install

```sh
go get github.com/fakhrilainur/fastws
```

Requires Go `1.27.5+`.

## Quickstart

### Managed NRT stream (auto-reconnect + resubscribe + app-level ping)

```go
package main

import (
	"context"
	"encoding/json/v2"
	"log"
	"os/signal"
	"syscall"
	"time"

	"github.com/fakhrilainur/fastws"
)

type bookTicker struct {
	Seq    uint64 `json:"u"`
	Symbol string `json:"s"`
	Bid    string `json:"b"`
	Ask    string `json:"a"`
}

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	cl := fastws.New(fastws.Config{
		URL:          "wss://stream.binance.com:9443/ws",
		ReadLimit:    64 << 10,
		IdleTimeout:  30 * time.Second,
		PingInterval: 15 * time.Second,
		OnConnected: func(_ context.Context, c *fastws.Conn) error {
			return c.WriteJSON(map[string]any{
				"method": "SUBSCRIBE",
				"params": []string{"btcusdt@bookTicker"},
				"id":     1,
			})
		},
		OnMessage: func(_ fastws.Opcode, payload []byte) bool {
			// Zero-copy: parse inline or copy with bytes.Clone before sending elsewhere.
			var tick bookTicker
			if err := json.Unmarshal(payload, &tick); err == nil && tick.Seq > 0 {
				log.Printf("%s bid=%s ask=%s", tick.Symbol, tick.Bid, tick.Ask)
			}
			return true
		},
	})

	if err := cl.RunManaged(ctx); err != nil && ctx.Err() == nil {
		log.Fatal(err)
	}
}
```

### Single-session mode (caller owns reconnects)

Call `cl.Run(ctx)` instead of `cl.RunManaged(ctx)`. This runs entirely on the caller's goroutine with zero background state machines.

## Benchmarks (Apple M1 Max, Go 1.27.5)

Measured against pre-encoded RFC 6455 loopback streams (64 KiB read buffer):

| Benchmark | `fastws` | `lxzan/gws` | `gobwas/ws` | `gorilla/websocket` |
|---|---:|---:|---:|---:|
| **Binance `@bookTicker` (~105 B)** | **18.3 ns/op** (0 B / 0 alloc) | 181.1 ns/op (16 B / 1 alloc) | 182.1 ns/op (0 B / 0 alloc) | 262.2 ns/op (520 B / 2 alloc) |
| **Lighter L2 Delta (~3.1 KB)** | **380.6 ns/op** (0 B / 0 alloc) | 452.9 ns/op (16 B / 1 alloc) | 862.6 ns/op (0 B / 0 alloc) | 1,605 ns/op (7,432 B / 9 alloc) |
| **16-Conn Fan-In (Binance)** | **22.1 ns/op** (0 B / 0 alloc) | 42.5 ns/op (16 B / 1 alloc) | 38.9 ns/op (0 B / 0 alloc) | 161.8 ns/op (520 B / 2 alloc) |
| **E2E Read + `json/v2.Unmarshal`** | **470.7 ns/op** (96 B / 1 alloc) | 640.2 ns/op (112 B / 2 alloc) | 643.0 ns/op (96 B / 1 alloc) | 732.0 ns/op (617 B / 3 alloc) |
| **100k Lighter Frames (Alloc / GC)** | **0.7 MB / 0 GC / 0s** | 2.3 MB / 1 GC / 165µs | 0.5 MB / 0 GC / 0s | 709.5 MB / 191 GC / 23ms |
| **Cancel Latency / Goroutine Leak** | **17 µs / 0 leak** | 1,634 µs / 0 leak | 1,874 µs / 0 leak | 1,942 µs / 0 leak |

Run locally:

```sh
go test -race -v ./...
go test -run '^$' -bench . -benchmem ./...
```

## Explicit Trade-offs

1. **Zero-copy slice lifetime:** `payload` passed to `OnMessage` aliases the internal read buffer and is overwritten on subsequent reads. Parse inline or copy with `bytes.Clone(payload)` if forwarding across goroutines.
2. **Inline reader loop:** `OnMessage` runs synchronously on the reader. Keep callbacks non-blocking so protocol `Ping` replies and TCP flow control stay responsive.
3. **Read buffer sizing:** Default is `32 KiB`. Use `16 KiB` for high connection density (500+ connections per process) or `64 KiB` for maximum single-stream burst throughput.
4. **Outgoing frame masking:** Uses a `crypto/rand`-seeded SplitMix64 generator per connection by default (fast and TLS-protected over `wss://`). Set `Config.StrictMaskRandom = true` for `crypto/rand` per frame over untrusted plain `ws://` proxies.
5. **UTF-8 validation:** `Config.CheckUTF8` defaults to `false` for maximum throughput since JSON decoders validate UTF-8; set `true` for strict RFC 6455 text frame validation.

## Disclaimer

This project was developed with assistance by Artificial Intelligence.

## License

MIT. See [LICENSE](LICENSE).
