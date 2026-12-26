package fastws

import (
	"bytes"
	"compress/flate"
	"encoding/binary"
	"errors"
	"io"
	"time"
	"unicode/utf8"
)

// readLoop is a zero-copy, zero-alloc-per-frame RFC 6455 & RFC 7692 frame reader.
// Frames fitting in the read buffer are sliced directly without memcpy or sync.Pool.
func (cl *Client) readLoop(conn *Conn, hs handshakeResult) error {
	buf := make([]byte, cl.cfg.ReadBufferSize)
	r, w := 0, 0
	if len(hs.initial) > 0 {
		if len(hs.initial) > len(buf) {
			buf = make([]byte, len(hs.initial))
		}
		w = copy(buf, hs.initial)
	}

	readLimit := cl.cfg.ReadLimit
	idleTimeout := cl.cfg.IdleTimeout
	deadlineStep := idleTimeout / 4
	checkUTF8 := cl.cfg.CheckUTF8
	onMsg := cl.cfg.OnMessage
	onPong := cl.cfg.OnPong
	raw := conn.raw

	var (
		inFrag       bool
		fragOp       Opcode
		fragDeflate  bool
		fragBuf      []byte
		largeBuf     []byte
		inflateOut   bytes.Buffer
		flateSrc     bytes.Reader
		flateTail    = []byte{0x00, 0x00, 0xff, 0xff, 0x01, 0x00, 0x00, 0xff, 0xff}
		flateReader  io.ReadCloser
		slideDict    []byte
		batchMsgs    uint64
		batchBytes   uint64
		lastDeadline time.Time
	)
	if hs.deflateActive && hs.serverTakeover && hs.serverWindowSize > 0 {
		slideDict = make([]byte, 0, hs.serverWindowSize)
	}
	defer func() {
		if flateReader != nil {
			_ = flateReader.Close()
		}
	}()

	flushStats := func() {
		if batchMsgs > 0 {
			cl.Stats.MessagesRead.Add(batchMsgs)
			cl.Stats.BytesRead.Add(batchBytes)
			cl.Stats.LastMsgUnix.Store(time.Now().UnixNano())
			batchMsgs = 0
			batchBytes = 0
		}
	}
	defer flushStats()

	updateDeadline := func() {
		if idleTimeout <= 0 {
			return
		}
		now := time.Now()
		if lastDeadline.IsZero() || now.Sub(lastDeadline) >= deadlineStep {
			_ = raw.SetReadDeadline(now.Add(idleTimeout))
			lastDeadline = now
		}
	}

	// fill ensures at least minBytes are available in buf[r:w], reading from raw only when needed.
	fill := func(minBytes int) error {
		if w-r >= minBytes {
			return nil
		}
		flushStats()
		if r > 0 {
			if r == w {
				r, w = 0, 0
			} else {
				w = copy(buf, buf[r:w])
				r = 0
			}
		}
		for w-r < minBytes {
			updateDeadline()
			n, err := raw.Read(buf[w:])
			if n > 0 {
				w += n
			}
			if err != nil {
				if w-r >= minBytes {
					return nil
				}
				return err
			}
		}
		return nil
	}

	// readExactInto reads len(dst) bytes from buf[r:w] + raw into dst.
	readExactInto := func(dst []byte) error {
		off := 0
		if avail := w - r; avail > 0 {
			copied := copy(dst, buf[r:w])
			r += copied
			off += copied
			if r == w {
				r, w = 0, 0
			}
		}
		for off < len(dst) {
			updateDeadline()
			n, err := raw.Read(dst[off:])
			if n > 0 {
				off += n
			}
			if err != nil {
				if off == len(dst) {
					return nil
				}
				return err
			}
		}
		return nil
	}

	// decompress inflates an RFC 7692 permessage-deflate payload with strict zip-bomb bound
	// and optional sliding window dictionary for server_context_takeover.
	decompress := func(src []byte) ([]byte, error) {
		inflateOut.Reset()
		flateSrc.Reset(src)
		combined := io.MultiReader(&flateSrc, bytes.NewReader(flateTail))
		if flateReader == nil {
			if len(slideDict) > 0 {
				flateReader = flate.NewReaderDict(combined, slideDict)
			} else {
				flateReader = flate.NewReader(combined)
			}
		} else {
			_ = flateReader.(flate.Resetter).Reset(combined, slideDict)
		}
		lr := io.LimitReader(flateReader, readLimit+1)
		n, err := inflateOut.ReadFrom(lr)
		if err != nil && err != io.EOF {
			return nil, err
		}
		if n > readLimit {
			return nil, ErrMessageTooLarge
		}
		out := inflateOut.Bytes()
		if hs.serverTakeover && hs.serverWindowSize > 0 && len(out) > 0 {
			slideDict = appendSlidingWindow(slideDict, out, hs.serverWindowSize)
		}
		return out, nil
	}

	for {
		if w-r < 2 {
			if err := fill(2); err != nil {
				return err
			}
		}

		b0 := buf[r]
		b1 := buf[r+1]
		fin := b0&0x80 != 0
		rsv1 := b0&0x40 != 0
		rsv23 := b0&0x30 != 0
		opcode := Opcode(b0 & 0x0f)
		masked := b1&0x80 != 0
		lenCode := b1 & 0x7f

		// RFC 6455 §5.1 / §5.2 validation BEFORE reading payload.
		if rsv23 || masked {
			_ = conn.WriteClose(1002, "protocol error")
			return ErrProtocol
		}

		hdrLen := 2
		var payloadLen int64
		switch {
		case lenCode < 126:
			payloadLen = int64(lenCode)
		case lenCode == 126:
			hdrLen = 4
			if w-r < 4 {
				if err := fill(4); err != nil {
					return err
				}
			}
			payloadLen = int64(binary.BigEndian.Uint16(buf[r+2 : r+4]))
		default: // 127
			hdrLen = 10
			if w-r < 10 {
				if err := fill(10); err != nil {
					return err
				}
			}
			if buf[r+2]&0x80 != 0 {
				_ = conn.WriteClose(1002, "invalid length MSB")
				return ErrProtocol
			}
			payloadLen = int64(binary.BigEndian.Uint64(buf[r+2 : r+10]))
		}

		// Control frames (0x8..0xA), valid even mid-fragment.
		if opcode >= 0x8 {
			if !fin || rsv1 || payloadLen > 125 {
				_ = conn.WriteClose(1002, "invalid control frame")
				return ErrProtocol
			}
			r += hdrLen
			var ctrl [125]byte
			ctrlPayload := ctrl[:int(payloadLen)]
			if payloadLen > 0 {
				if err := readExactInto(ctrlPayload); err != nil {
					return err
				}
			}
			switch opcode {
			case OpcodePing:
				if err := conn.WritePong(ctrlPayload); err != nil {
					return err
				}
			case OpcodePong:
				if onPong != nil {
					onPong(ctrlPayload)
				}
			case OpcodeClose:
				code, reason, err := parseAndValidateClose(ctrlPayload, checkUTF8)
				if err != nil {
					_ = conn.WriteClose(1002, "invalid close frame")
					return err
				}
				_ = conn.WriteClose(code, "")
				return &CloseError{Code: code, Reason: reason}
			default:
				_ = conn.WriteClose(1002, "unknown control opcode")
				return ErrProtocol
			}
			continue
		}

		// Data frames (0x0 Continuation, 0x1 Text, 0x2 Binary).
		if opcode > OpcodeBinary {
			_ = conn.WriteClose(1002, "unknown data opcode")
			return ErrProtocol
		}
		if rsv1 && (!hs.deflateActive || opcode == OpcodeContinuation) {
			_ = conn.WriteClose(1002, "unexpected rsv1")
			return ErrProtocol
		}
		// Strict pre-allocation ReadLimit check!
		if payloadLen > readLimit {
			_ = conn.WriteClose(1009, "message too large")
			return ErrMessageTooLarge
		}

		// Validate fragmentation transitions before allocating/reading.
		if opcode == OpcodeContinuation {
			if !inFrag {
				_ = conn.WriteClose(1002, "unexpected continuation")
				return ErrProtocol
			}
			if int64(len(fragBuf))+payloadLen > readLimit {
				_ = conn.WriteClose(1009, "fragmented message too large")
				return ErrMessageTooLarge
			}
		} else if inFrag {
			_ = conn.WriteClose(1002, "expected continuation")
			return ErrProtocol
		}

		r += hdrLen
		plen := int(payloadLen)

		// === FAST PATH: unfragmented, uncompressed, already inside buf[r:w] ===
		if fin && !inFrag && !rsv1 && w-r >= plen {
			payload := buf[r : r+plen]
			r += plen
			if checkUTF8 && opcode == OpcodeText && !utf8.Valid(payload) {
				_ = conn.WriteClose(1007, "invalid utf-8")
				return ErrInvalidUTF8
			}
			batchMsgs++
			batchBytes += uint64(plen)
			if onMsg != nil && !onMsg(opcode, payload) {
				return nil
			}
			continue
		}

		// Read payload into either buf[r:r+plen] (zero-copy) or conservative largeBuf.
		var framePayload []byte
		if plen == 0 {
			framePayload = nil
		} else if plen <= len(buf) {
			if err := fill(plen); err != nil {
				return err
			}
			framePayload = buf[r : r+plen]
			r += plen
		} else {
			largeBuf = largeBuf[:0]
			rem := plen
			for rem > 0 {
				chunk := min(rem, max(4096, len(largeBuf)))
				start := len(largeBuf)
				if cap(largeBuf) < start+chunk {
					nextCap := min(plen, max(start+chunk, cap(largeBuf)*2))
					grown := make([]byte, start, nextCap)
					copy(grown, largeBuf)
					largeBuf = grown
				}
				largeBuf = largeBuf[:start+chunk]
				if err := readExactInto(largeBuf[start:]); err != nil {
					return err
				}
				rem -= chunk
			}
			framePayload = largeBuf
		}

		if fin && !inFrag {
			msg := framePayload
			if rsv1 {
				var err error
				msg, err = decompress(msg)
				if err != nil {
					if errors.Is(err, ErrMessageTooLarge) {
						_ = conn.WriteClose(1009, "decompressed message too large")
					}
					return err
				}
			}
			if checkUTF8 && opcode == OpcodeText && !utf8.Valid(msg) {
				_ = conn.WriteClose(1007, "invalid utf-8")
				return ErrInvalidUTF8
			}
			batchMsgs++
			batchBytes += uint64(len(msg))
			if onMsg != nil && !onMsg(opcode, msg) {
				return nil
			}
			continue
		}

		// Fragmented message accumulation (already bounds-checked against readLimit).
		if !inFrag {
			inFrag = true
			fragOp = opcode
			fragDeflate = rsv1
			fragBuf = fragBuf[:0]
		}
		fragBuf = append(fragBuf, framePayload...)
		if !fin {
			continue
		}

		inFrag = false
		msg := fragBuf
		if fragDeflate {
			var err error
			msg, err = decompress(msg)
			if err != nil {
				if errors.Is(err, ErrMessageTooLarge) {
					_ = conn.WriteClose(1009, "decompressed message too large")
				}
				return err
			}
		}
		if checkUTF8 && fragOp == OpcodeText && !utf8.Valid(msg) {
			_ = conn.WriteClose(1007, "invalid utf-8")
			return ErrInvalidUTF8
		}
		batchMsgs++
		batchBytes += uint64(len(msg))
		if onMsg != nil && !onMsg(fragOp, msg) {
			return nil
		}
	}
}

func appendSlidingWindow(dict, p []byte, maxSize int) []byte {
	if len(p) >= maxSize {
		dict = dict[:0]
		return append(dict, p[len(p)-maxSize:]...)
	}
	if len(dict)+len(p) <= maxSize {
		return append(dict, p...)
	}
	overflow := len(dict) + len(p) - maxSize
	copy(dict, dict[overflow:])
	dict = dict[:len(dict)-overflow]
	return append(dict, p...)
}

func parseAndValidateClose(payload []byte, checkUTF8 bool) (uint16, string, error) {
	if len(payload) == 0 {
		return 1000, "", nil
	}
	if len(payload) == 1 {
		return 0, "", ErrProtocol
	}
	code := binary.BigEndian.Uint16(payload[:2])
	// RFC 6455 §7.4.1 forbidden wire status codes.
	if code < 1000 || code >= 5000 || code == 1004 || code == 1005 || code == 1006 || code == 1015 || (code >= 1016 && code < 3000) {
		return 0, "", ErrProtocol
	}
	reasonBytes := payload[2:]
	if checkUTF8 && !utf8.Valid(reasonBytes) {
		return 0, "", ErrInvalidUTF8
	}
	return code, string(reasonBytes), nil
}
