package decoy

import (
	"bytes"
	"encoding/binary"
	"io"
	"net"
	"sync"
	"testing"
	"time"
)

func makeTestClientHello(sni string, paddingLen int) []byte {
	sniExt := make([]byte, 9+len(sni))
	binary.BigEndian.PutUint16(sniExt[0:2], 0x0000)
	binary.BigEndian.PutUint16(sniExt[2:4], uint16(5+len(sni)))
	binary.BigEndian.PutUint16(sniExt[4:6], uint16(3+len(sni)))
	sniExt[6] = 0x00
	binary.BigEndian.PutUint16(sniExt[7:9], uint16(len(sni)))
	copy(sniExt[9:], sni)

	var padExt []byte
	if paddingLen >= 0 {
		padExt = make([]byte, 4+paddingLen)
		binary.BigEndian.PutUint16(padExt[0:2], 0x0015)
		binary.BigEndian.PutUint16(padExt[2:4], uint16(paddingLen))
	}

	supVer := []byte{0x00, 0x2b, 0x00, 0x03, 0x02, 0x03, 0x04}
	extsLen := len(sniExt) + len(supVer) + len(padExt)
	hsLen := 2 + 32 + 1 + 32 + 2 + 4 + 2 + 2 + extsLen
	recLen := 4 + hsLen

	buf := make([]byte, 0, 5+recLen)
	buf = append(buf, 0x16, 0x03, 0x01, byte(recLen>>8), byte(recLen))
	buf = append(buf, 0x01, byte(hsLen>>16), byte(hsLen>>8), byte(hsLen))
	buf = append(buf, 0x03, 0x03)
	buf = append(buf, bytes.Repeat([]byte{0xaa}, 32)...)
	buf = append(buf, 32)
	buf = append(buf, bytes.Repeat([]byte{0xbb}, 32)...)
	buf = append(buf, 0x00, 0x04, 0x13, 0x01, 0x13, 0x02)
	buf = append(buf, 0x01, 0x00)
	buf = append(buf, byte(extsLen>>8), byte(extsLen))
	buf = append(buf, sniExt...)
	buf = append(buf, supVer...)
	buf = append(buf, padExt...)
	return buf
}

func TestBuildDecoyClientHelloExactLength(t *testing.T) {
	cases := []struct {
		name    string
		realSNI string
		spoof   string
		pad     int
	}{
		{"same_length", "vpn.example.net", "cdn.example.org", 64},
		{"longer_spoof_with_padding", "a.co", "www.speedtest.net", 100},
		{"shorter_spoof_with_padding", "very.long.vpn.endpoint.example.com", "ok.io", 40},
		{"shorter_spoof_no_padding", "very.long.vpn.endpoint.example.com", "ok.io", -1},
		{"longer_spoof_no_padding", "a.io", "www.speedtest.net", -1},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			realHello := makeTestClientHello(tc.realSNI, tc.pad)
			decoyHello, err := BuildDecoyClientHello(realHello, tc.spoof)
			if err != nil {
				t.Fatalf("BuildDecoyClientHello failed: %v", err)
			}
			if len(decoyHello) != len(realHello) {
				t.Fatalf("length mismatch: got %d, want %d", len(decoyHello), len(realHello))
			}
			parsed, err := ParseClientHello(decoyHello)
			if err != nil {
				t.Fatalf("ParseClientHello(decoy) failed: %v", err)
			}
			if parsed.SNIName != tc.spoof {
				t.Fatalf("parsed SNI = %q, want %q", parsed.SNIName, tc.spoof)
			}
		})
	}
}

func TestDecoyBaitWaitsBeforeSendingRealData(t *testing.T) {
	// Start a local listener simulating the remote server.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	var mu sync.Mutex
	var events []string

	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				var hdr [5]byte
				if _, err := io.ReadFull(conn, hdr[:]); err != nil {
					return
				}
				recLen := int(binary.BigEndian.Uint16(hdr[3:5]))
				buf := make([]byte, 5+recLen)
				copy(buf[:5], hdr[:])
				if _, err := io.ReadFull(conn, buf[5:]); err != nil {
					return
				}
				info, err := ParseClientHello(buf)
				if err != nil {
					return
				}
				mu.Lock()
				events = append(events, info.SNIName)
				mu.Unlock()
				if info.SNIName == "www.speedtest.net" {
					// Simulate ServerHello response to complete handshake bait.
					_, _ = conn.Write([]byte{0x16, 0x03, 0x03, 0x00, 0x02, 0x02, 0x00})
				}
			}(c)
		}
	}()

	realConn, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer realConn.Close()

	eng := NewEngine()
	wrapped := eng.WrapConn(realConn, ln.Addr().String(), Rule{
		RealSNI:            "real.secret.vpn",
		SpoofDomain:        "www.speedtest.net",
		Method:             "decoy222",
		WaitMode:           ModeBaitHandshake,
		FragmentAfterDecoy: true,
		FragmentChunkMin:   40,
		FragmentChunkMax:   80,
		FragmentDelayMsMin: 1,
		FragmentDelayMsMax: 2,
		BaitTimeoutMs:      1500,
	})

	hello := makeTestClientHello("real.secret.vpn", 64)
	if _, err := wrapped.Write(hello); err != nil {
		t.Fatalf("wrapped.Write failed: %v", err)
	}

	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		mu.Lock()
		n := len(events)
		mu.Unlock()
		if n >= 2 {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}

	mu.Lock()
	defer mu.Unlock()
	if len(events) != 2 || events[0] != "www.speedtest.net" || events[1] != "real.secret.vpn" {
		t.Fatalf("unexpected SNI sequence: %v (want [www.speedtest.net real.secret.vpn])", events)
	}
}
