package decoy

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"time"
)

// WaitMode controls how the iOS decoy engine sends and waits for the decoy SNI
// before transmitting the real TLS ClientHello ("đợi mồi SNI xong mới gửi dữ liệu").
type WaitMode string

const (
	// ModeBaitTTL dials a bait TCP socket to dstIP:port with IP_TTL < hopCount,
	// writes an exact-length decoy ClientHello(spoofSNI), waits until FIONWRITE == 0
	// and (RTT + RTTVAR) elapses so the decoy reaches the DPI middlebox before
	// expiring short of the server, tears down the bait, then sends the real ClientHello.
	ModeBaitTTL WaitMode = "bait-ttl"

	// ModeBaitHandshake dials a bait TCP connection at normal TTL, sends the decoy
	// ClientHello(spoofSNI), waits for the ServerHello / TLS response (or timeout)
	// so CDN/IP-cache DPI completes the decoy exchange, then sends the real ClientHello.
	ModeBaitHandshake WaitMode = "bait-handshake"

	// ModeSendfileProbe attempts same-connection XNU sendfile + page overwrite +
	// TTL restore on Darwin, automatically falling back to ModeBaitTTL via TTLCache
	// if the kernel copied the mbuf into so_snd.
	ModeSendfileProbe WaitMode = "sendfile-probe"
)

// Rule configures decoy222 SNI spoofing for a matching outbound destination.
type Rule struct {
	TargetHost          string   `json:"targetHost"`
	TargetPort          int      `json:"targetPort"`
	RealSNI             string   `json:"realSni"`
	SpoofDomain         string   `json:"spoofDomain"`
	Method              string   `json:"method"` // "decoy222"
	SpoofTTL            int      `json:"spoofTtl"`
	WaitMode            WaitMode `json:"waitMode"`
	FragmentAfterDecoy  bool     `json:"fragmentAfterDecoy"`
	FragmentChunkMin    int      `json:"fragmentChunkMin"`
	FragmentChunkMax    int      `json:"fragmentChunkMax"`
	FragmentDelayMsMin  int      `json:"fragmentDelayMsMin"`
	FragmentDelayMsMax  int      `json:"fragmentDelayMsMax"`
	BaitTimeoutMs       int      `json:"baitTimeoutMs"`
}

// Telemetry exposes runtime decoy SNI counters for the iOS dashboard and WebUI.
type Telemetry struct {
	DecoysSent       int64  `json:"decoysSent"`
	DecoysSucceeded  int64  `json:"decoysSucceeded"`
	DecoysFailed     int64  `json:"decoysFailed"`
	LastSpoofDomain  string `json:"lastSpoofDomain"`
	LastTarget       string `json:"lastTarget"`
	LastWaitMode     string `json:"lastWaitMode"`
	LastHopCount     int    `json:"lastHopCount"`
	LastDecoyTTL     int    `json:"lastDecoyTtl"`
	LastWaitMs       int64  `json:"lastWaitMs"`
}

// Engine coordinates hop caching, bait-before-data sequencing, and telemetry.
type Engine struct {
	cache            *TTLCache
	decoysSent       atomic.Int64
	decoysSucceeded  atomic.Int64
	decoysFailed     atomic.Int64
	mu               sync.RWMutex
	lastSpoofDomain  string
	lastTarget       string
	lastWaitMode     string
	lastHopCount     int
	lastDecoyTTL     int
	lastWaitMs       int64
}

func NewEngine() *Engine {
	return &Engine{cache: NewTTLCache()}
}

func (e *Engine) Snapshot() Telemetry {
	e.mu.RLock()
	defer e.mu.RUnlock()
	return Telemetry{
		DecoysSent:      e.decoysSent.Load(),
		DecoysSucceeded: e.decoysSucceeded.Load(),
		DecoysFailed:    e.decoysFailed.Load(),
		LastSpoofDomain: e.lastSpoofDomain,
		LastTarget:      e.lastTarget,
		LastWaitMode:    e.lastWaitMode,
		LastHopCount:    e.lastHopCount,
		LastDecoyTTL:    e.lastDecoyTTL,
		LastWaitMs:      e.lastWaitMs,
	}
}

func (e *Engine) recordMeta(spoof, target, mode string, hops, ttl int, waitMs int64) {
	e.mu.Lock()
	e.lastSpoofDomain = spoof
	e.lastTarget = target
	e.lastWaitMode = mode
	e.lastHopCount = hops
	e.lastDecoyTTL = ttl
	e.lastWaitMs = waitMs
	e.mu.Unlock()
}

// DialAndWrap wraps an already-dialed net.Conn with DecoyConn so the first
// TLS ClientHello write executes the configured decoy wait sequence before
// sending the real ClientHello on the wire.
func (e *Engine) WrapConn(conn net.Conn, remoteAddr string, rule Rule) net.Conn {
	if conn == nil || rule.SpoofDomain == "" {
		return conn
	}
	if rule.WaitMode == "" {
		rule.WaitMode = ModeBaitTTL
	}
	if rule.BaitTimeoutMs <= 0 {
		rule.BaitTimeoutMs = 1800
	}
	if rule.FragmentChunkMin <= 0 {
		rule.FragmentChunkMin = 24
	}
	if rule.FragmentChunkMax < rule.FragmentChunkMin {
		rule.FragmentChunkMax = 48
	}
	if rule.FragmentDelayMsMin <= 0 {
		rule.FragmentDelayMsMin = 6
	}
	if rule.FragmentDelayMsMax < rule.FragmentDelayMsMin {
		rule.FragmentDelayMsMax = 15
	}
	return &DecoyConn{
		Conn:       conn,
		engine:     e,
		remoteAddr: remoteAddr,
		rule:       rule,
	}
}

// DecoyConn intercepts the first TLS ClientHello write, sends the decoy SNI bait
// and waits for completion before forwarding the real payload.
type DecoyConn struct {
	net.Conn
	engine     *Engine
	remoteAddr string
	rule       Rule
	once       sync.Once
	mu         sync.Mutex
}

func (c *DecoyConn) Write(p []byte) (int, error) {
	var firstErr error
	var handled bool
	c.once.Do(func() {
		if !IsClientHello(p) {
			return
		}
		handled = true
		firstErr = c.sendWithDecoy(p)
	})
	if handled {
		if firstErr != nil {
			return 0, firstErr
		}
		return len(p), nil
	}
	return c.Conn.Write(p)
}

func (c *DecoyConn) sendWithDecoy(realPayload []byte) error {
	decoyPayload, err := BuildDecoyClientHello(realPayload, c.rule.SpoofDomain)
	if err != nil {
		// Fall back cleanly if ClientHello cannot be rewritten.
		_, werr := c.Conn.Write(realPayload)
		return werr
	}

	c.engine.decoysSent.Add(1)
	start := time.Now()
	timeout := time.Duration(c.rule.BaitTimeoutMs) * time.Millisecond

	mode := c.rule.WaitMode
	var hopCount, usedTTL int
	var baitErr error

	switch mode {
	case ModeBaitHandshake:
		baitErr = sendBaitHandshake(c.remoteAddr, decoyPayload, timeout)
	case ModeSendfileProbe:
		var ok bool
		ok, hopCount, usedTTL, baitErr = trySendfileSameConn(c.Conn, c.engine.cache, c.remoteAddr, decoyPayload, realPayload, c.rule.SpoofTTL, timeout)
		if ok && baitErr == nil {
			c.engine.decoysSucceeded.Add(1)
			c.engine.recordMeta(c.rule.SpoofDomain, c.remoteAddr, string(mode), hopCount, usedTTL, time.Since(start).Milliseconds())
			return nil
		}
		// Fallback to bait-ttl if XNU sendfile copied mbuf or probe didn't complete.
		mode = ModeBaitTTL
		fallthrough
	case ModeBaitTTL:
		hopCount, usedTTL, baitErr = sendBaitLowTTL(c.engine.cache, c.remoteAddr, decoyPayload, c.rule.SpoofTTL, timeout)
	default:
		baitErr = sendBaitHandshake(c.remoteAddr, decoyPayload, timeout)
	}

	waitMs := time.Since(start).Milliseconds()
	c.engine.recordMeta(c.rule.SpoofDomain, c.remoteAddr, string(mode), hopCount, usedTTL, waitMs)
	if baitErr != nil {
		c.engine.decoysFailed.Add(1)
	} else {
		c.engine.decoysSucceeded.Add(1)
	}

	// Now that the decoy SNI bait has finished ("đợi mồi SNI xong mới gửi dữ liệu"),
	// transmit the real ClientHello, optionally fragmented at TLS record/handshake level.
	if c.rule.FragmentAfterDecoy {
		return writeFragmented(c.Conn, realPayload, c.rule.FragmentChunkMin, c.rule.FragmentChunkMax, c.rule.FragmentDelayMsMin, c.rule.FragmentDelayMsMax)
	}
	_, err = c.Conn.Write(realPayload)
	return err
}

// sendBaitHandshake opens a decoy TLS connection to remoteAddr, sends the decoy
// ClientHello, waits for the ServerHello / peer response (or timeout) so the
// decoy SNI session completes before real data is dispatched.
func sendBaitHandshake(remoteAddr string, decoyHello []byte, timeout time.Duration) error {
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	d := net.Dialer{Timeout: timeout}
	conn, err := d.DialContext(ctx, "tcp", remoteAddr)
	if err != nil {
		return err
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(timeout))
	if _, err := conn.Write(decoyHello); err != nil {
		return err
	}
	// Wait for decoy ServerHello / TLS alert so the middlebox sees full bait exchange.
	var hdr [5]byte
	_, err = io.ReadFull(conn, hdr[:])
	if err != nil && !errors.Is(err, io.EOF) {
		return err
	}
	return nil
}

func writeFragmented(w io.Writer, data []byte, minLen, maxLen, minDelayMs, maxDelayMs int) error {
	off := 0
	for off < len(data) {
		chunk := randRange(minLen, maxLen)
		if chunk <= 0 {
			chunk = 32
		}
		if off+chunk > len(data) {
			chunk = len(data) - off
		}
		n, err := w.Write(data[off : off+chunk])
		if err != nil {
			return err
		}
		off += n
		if off < len(data) {
			d := randRange(minDelayMs, maxDelayMs)
			if d > 0 {
				time.Sleep(time.Duration(d) * time.Millisecond)
			}
		}
	}
	return nil
}

func randRange(lo, hi int) int {
	if hi <= lo {
		return lo
	}
	var b [2]byte
	_, _ = rand.Read(b[:])
	span := hi - lo + 1
	return lo + int(uint16(b[0])<<8|uint16(b[1]))%span
}

func splitHost(addr string) string {
	h, _, err := net.SplitHostPort(addr)
	if err != nil {
		return addr
	}
	return h
}

func formatProbeErr(op string, err error) error {
	if err == nil {
		return nil
	}
	return fmt.Errorf("decoy %s: %w", op, err)
}
