package fastws

import (
	"crypto/rand"
	"encoding/binary"
	"encoding/json/v2"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"time"
)

// Conn wraps an active WebSocket connection with serialized, race-free,
// low-allocation writes.
type Conn struct {
	raw              net.Conn
	writeMu          sync.Mutex
	writeBuf         []byte
	writeTimeout     time.Duration
	strictMaskRandom bool
	closed           atomic.Bool
	stats            *Stats
	maskSeed         uint64
}

func newConn(raw net.Conn, writeTimeout time.Duration, strictMaskRandom bool, stats *Stats) *Conn {
	var seedBytes [8]byte
	_, _ = rand.Read(seedBytes[:])
	return &Conn{
		raw:              raw,
		writeBuf:         make([]byte, 0, 512),
		writeTimeout:     writeTimeout,
		strictMaskRandom: strictMaskRandom,
		stats:            stats,
		maskSeed:         binary.LittleEndian.Uint64(seedBytes[:]),
	}
}

func (c *Conn) nextMaskKey() [4]byte {
	var k [4]byte
	if c.strictMaskRandom {
		_, _ = rand.Read(k[:])
		return k
	}
	// Fast SplitMix64-stepped mask seeded from crypto/rand per connection.
	c.maskSeed += 0x9e3779b97f4a7c15
	z := c.maskSeed
	z = (z ^ (z >> 30)) * 0xbf58476d1ce4e5b9
	z = (z ^ (z >> 27)) * 0x94d049bb133111eb
	z = z ^ (z >> 31)
	binary.LittleEndian.PutUint32(k[:], uint32(z))
	return k
}

func (c *Conn) writeFrameLocked(opcode Opcode, payload []byte) error {
	n := len(payload)
	hdrLen := 2 + 4 // base + 4-byte client mask
	switch {
	case n < 126:
	case n <= 65535:
		hdrLen += 2
	default:
		hdrLen += 8
	}

	need := hdrLen + n
	if cap(c.writeBuf) < need {
		c.writeBuf = make([]byte, need)
	} else {
		c.writeBuf = c.writeBuf[:need]
	}

	b := c.writeBuf
	b[0] = 0x80 | byte(opcode) // FIN=1
	off := 2
	switch {
	case n < 126:
		b[1] = 0x80 | byte(n)
	case n <= 65535:
		b[1] = 0x80 | 126
		binary.BigEndian.PutUint16(b[2:4], uint16(n))
		off = 4
	default:
		b[1] = 0x80 | 127
		binary.BigEndian.PutUint64(b[2:10], uint64(n))
		off = 10
	}

	mask := c.nextMaskKey()
	copy(b[off:off+4], mask[:])
	dst := b[hdrLen:]
	copy(dst, payload)
	maskBytes(dst, mask)

	if c.writeTimeout > 0 {
		_ = c.raw.SetWriteDeadline(time.Now().Add(c.writeTimeout))
	}
	if err := writeFull(c.raw, b); err != nil {
		c.stats.WriteErrors.Add(1)
		return err
	}
	c.stats.Writes.Add(1)
	return nil
}

func (c *Conn) writeFrame(opcode Opcode, payload []byte) error {
	c.writeMu.Lock()
	defer c.writeMu.Unlock()
	if c.closed.Load() {
		return ErrClosed
	}
	return c.writeFrameLocked(opcode, payload)
}

// WriteText sends a text frame safely from any goroutine.
func (c *Conn) WriteText(data []byte) error { return c.writeFrame(OpcodeText, data) }

// WriteBinary sends a binary frame safely from any goroutine.
func (c *Conn) WriteBinary(data []byte) error { return c.writeFrame(OpcodeBinary, data) }

// WriteJSON marshals v using encoding/json/v2 and sends it as a text frame.
func (c *Conn) WriteJSON(v any) error {
	data, err := json.Marshal(v)
	if err != nil {
		return err
	}
	return c.writeFrame(OpcodeText, data)
}

// WritePing sends an RFC 6455 Ping frame safely from any goroutine.
func (c *Conn) WritePing(payload []byte) error {
	if len(payload) > 125 {
		return ErrProtocol
	}
	return c.writeFrame(OpcodePing, payload)
}

// WritePong sends an RFC 6455 Pong frame safely from any goroutine.
func (c *Conn) WritePong(payload []byte) error {
	if len(payload) > 125 {
		return ErrProtocol
	}
	return c.writeFrame(OpcodePong, payload)
}

// WriteClose sends an RFC 6455 Close frame once and closes the underlying connection.
func (c *Conn) WriteClose(code uint16, reason string) error {
	c.writeMu.Lock()
	if c.closed.Swap(true) {
		c.writeMu.Unlock()
		return nil
	}
	var body [125]byte
	n := 0
	if code >= 1000 {
		binary.BigEndian.PutUint16(body[:2], code)
		n = 2
		if len(reason) > 123 {
			reason = reason[:123]
		}
		n += copy(body[2:], reason)
	}
	err := c.writeFrameLocked(OpcodeClose, body[:n])
	c.writeMu.Unlock()
	_ = c.raw.Close()
	return err
}

// Close closes the underlying network connection immediately.
func (c *Conn) Close() error {
	c.closed.Store(true)
	return c.raw.Close()
}

// NetConn returns the underlying net.Conn for advanced inspection (e.g. RemoteAddr).
func (c *Conn) NetConn() net.Conn {
	return c.raw
}

func writeFull(w io.Writer, p []byte) error {
	for len(p) > 0 {
		n, err := w.Write(p)
		if err != nil {
			return err
		}
		p = p[n:]
	}
	return nil
}

// maskBytes applies RFC 6455 4-byte XOR mask 8 bytes at a time.
func maskBytes(b []byte, key [4]byte) {
	k32 := binary.LittleEndian.Uint32(key[:])
	k64 := uint64(k32) | (uint64(k32) << 32)
	i := 0
	for ; i+8 <= len(b); i += 8 {
		v := binary.LittleEndian.Uint64(b[i:]) ^ k64
		binary.LittleEndian.PutUint64(b[i:], v)
	}
	for ; i < len(b); i++ {
		b[i] ^= key[i&3]
	}
}
