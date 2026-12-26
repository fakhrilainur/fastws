package fastws

import (
	"bytes"
	"context"
	"encoding/json/v2"
	"fmt"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

var (
	benchBinancePayload = []byte(`{"u":400900217,"s":"BTCUSDT","b":"96543.20000000","B":"3.12000000","a":"96543.30000000","A":"1.45000000"}`)
	benchLighterPayload = buildBenchLighterPayload()
)

func buildBenchLighterPayload() []byte {
	var buf bytes.Buffer
	buf.WriteString(`{"channel":"order_book:1","type":"update/order_book","offset":98412345,"order_book":{"code":0,"asks":[`)
	for i := 0; i < 40; i++ {
		if i > 0 {
			buf.WriteByte(',')
		}
		fmt.Fprintf(&buf, `{"price":"%d.%02d","size":"%d.%04d"}`, 96543+i, i%100, i+1, (i*137)%10000)
	}
	buf.WriteString(`],"bids":[`)
	for i := 0; i < 40; i++ {
		if i > 0 {
			buf.WriteByte(',')
		}
		fmt.Fprintf(&buf, `{"price":"%d.%02d","size":"%d.%04d"}`, 96542-i, (99-i)%100, i+2, (i*251)%10000)
	}
	buf.WriteString(`]}}`)
	return buf.Bytes()
}

func startBenchStreamServer(b *testing.B, batch []byte) string {
	b.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		b.Fatal(err)
	}
	b.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				if tc, ok := conn.(*net.TCPConn); ok {
					_ = tc.SetNoDelay(true)
				}
				if err := testUpgradeConn(conn, "", nil); err != nil {
					return
				}
				for {
					if _, err := conn.Write(batch); err != nil {
						return
					}
				}
			}(c)
		}
	}()
	return "ws://" + ln.Addr().String()
}

func BenchmarkBinanceBookTicker(b *testing.B) {
	batch := bytes.Repeat(testEncodeServerFrame(byte(OpcodeText), true, benchBinancePayload), 256)
	urlStr := startBenchStreamServer(b, batch)

	var remaining atomic.Int64
	remaining.Store(int64(b.N))
	var sink byte

	cl := New(Config{
		URL:            urlStr,
		ReadBufferSize: 64 << 10,
		IdleTimeout:    10 * time.Second,
		OnMessage: func(_ Opcode, p []byte) bool {
			if len(p) > 0 {
				sink ^= p[0]
			}
			return remaining.Add(-1) > 0
		},
	})

	b.ReportAllocs()
	b.SetBytes(int64(len(benchBinancePayload)))
	b.ResetTimer()
	if err := cl.Run(context.Background()); err != nil {
		b.Fatal(err)
	}
	b.StopTimer()
	_ = sink
}

func BenchmarkLighterOrderbookDelta(b *testing.B) {
	batch := bytes.Repeat(testEncodeServerFrame(byte(OpcodeText), true, benchLighterPayload), 32)
	urlStr := startBenchStreamServer(b, batch)

	var remaining atomic.Int64
	remaining.Store(int64(b.N))
	var sink byte

	cl := New(Config{
		URL:            urlStr,
		ReadBufferSize: 64 << 10,
		IdleTimeout:    10 * time.Second,
		OnMessage: func(_ Opcode, p []byte) bool {
			if len(p) > 0 {
				sink ^= p[0]
			}
			return remaining.Add(-1) > 0
		},
	})

	b.ReportAllocs()
	b.SetBytes(int64(len(benchLighterPayload)))
	b.ResetTimer()
	if err := cl.Run(context.Background()); err != nil {
		b.Fatal(err)
	}
	b.StopTimer()
	_ = sink
}

func BenchmarkMultiConn16FanIn(b *testing.B) {
	const numConns = 16
	batch := bytes.Repeat(testEncodeServerFrame(byte(OpcodeText), true, benchBinancePayload), 128)
	urlStr := startBenchStreamServer(b, batch)
	perConn := max(1, b.N/numConns)

	b.ReportAllocs()
	b.SetBytes(int64(len(benchBinancePayload)))
	b.ResetTimer()

	var wg sync.WaitGroup
	errCh := make(chan error, numConns)
	for i := 0; i < numConns; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			var rem atomic.Int64
			rem.Store(int64(perConn))
			var sink byte
			cl := New(Config{
				URL:            urlStr,
				ReadBufferSize: 64 << 10,
				IdleTimeout:    10 * time.Second,
				OnMessage: func(_ Opcode, p []byte) bool {
					if len(p) > 0 {
						sink ^= p[0]
					}
					return rem.Add(-1) > 0
				},
			})
			if err := cl.Run(context.Background()); err != nil {
				errCh <- err
			}
			_ = sink
		}()
	}
	wg.Wait()
	b.StopTimer()
	close(errCh)
	for err := range errCh {
		b.Fatal(err)
	}
}

type benchBookTicker struct {
	Seq    uint64 `json:"u"`
	Symbol string `json:"s"`
	Bid    string `json:"b"`
	BidQty string `json:"B"`
	Ask    string `json:"a"`
	AskQty string `json:"A"`
}

func BenchmarkE2EBookTickerJsonV2(b *testing.B) {
	batch := bytes.Repeat(testEncodeServerFrame(byte(OpcodeText), true, benchBinancePayload), 256)
	urlStr := startBenchStreamServer(b, batch)

	var remaining atomic.Int64
	remaining.Store(int64(b.N))
	var seqSink uint64

	cl := New(Config{
		URL:            urlStr,
		ReadBufferSize: 64 << 10,
		IdleTimeout:    10 * time.Second,
		OnMessage: func(_ Opcode, p []byte) bool {
			var msg benchBookTicker
			if err := json.Unmarshal(p, &msg); err == nil {
				seqSink += msg.Seq
			}
			return remaining.Add(-1) > 0
		},
	})

	b.ReportAllocs()
	b.SetBytes(int64(len(benchBinancePayload)))
	b.ResetTimer()
	if err := cl.Run(context.Background()); err != nil {
		b.Fatal(err)
	}
	b.StopTimer()
	_ = seqSink
}
