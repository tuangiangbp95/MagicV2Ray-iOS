package decoy

import (
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"strings"
)

var (
	ErrNotClientHello   = errors.New("decoy: payload is not a TLS ClientHello")
	ErrSNINotFound      = errors.New("decoy: SNI extension not found in ClientHello")
	ErrInvalidSpoofName = errors.New("decoy: invalid spoof domain")
)

// Span marks a [Start, End) byte range inside a ClientHello buffer.
type Span struct {
	Start int
	End   int
}

// ClientHelloInfo captures the structural offsets of a TLS ClientHello record
// needed to build an exact-length decoy ClientHello.
type ClientHelloInfo struct {
	RecordLenOff  int
	HandshakeOff  int
	HandshakeLen  int
	RandomOff     int
	SessionIDOff  int
	SessionIDLen  int
	ExtsLenOff    int
	ExtsStart     int
	ExtsEnd       int
	SNIExtStart   int
	SNIExtLenOff  int
	SNIListLenOff int
	SNINameLenOff int
	SNINameStart  int
	SNINameEnd    int
	SNIName       string
	PadExtStart   int
	PadExtLenOff  int
	PadDataStart  int
	PadDataLen    int
	HasKeyShare   bool
}

// IsClientHello reports whether data begins with a complete TLS Handshake
// ClientHello record (content type 0x16, handshake type 0x01).
func IsClientHello(data []byte) bool {
	if len(data) < 43 {
		return false
	}
	if data[0] != 0x16 || data[1] != 0x03 {
		return false
	}
	recLen := int(binary.BigEndian.Uint16(data[3:5]))
	if 5+recLen > len(data) || recLen < 38 {
		return false
	}
	return data[5] == 0x01
}

// ParseClientHello inspects a single TLS record containing a ClientHello and
// extracts SNI, padding extension, Random, and SessionID offsets.
func ParseClientHello(data []byte) (*ClientHelloInfo, error) {
	if !IsClientHello(data) {
		return nil, ErrNotClientHello
	}
	recLen := int(binary.BigEndian.Uint16(data[3:5]))
	recEnd := 5 + recLen
	if recEnd > len(data) {
		return nil, ErrNotClientHello
	}

	hsLen := int(data[6])<<16 | int(data[7])<<8 | int(data[8])
	if 9+hsLen > recEnd || hsLen < 34 {
		return nil, ErrNotClientHello
	}

	pos := 9 + 2 // skip client_version (2)
	info := &ClientHelloInfo{
		RecordLenOff: 3,
		HandshakeOff: 5,
		HandshakeLen: hsLen,
		RandomOff:    pos,
	}
	pos += 32 // skip random

	if pos >= recEnd {
		return nil, ErrNotClientHello
	}
	sidLen := int(data[pos])
	info.SessionIDOff = pos
	info.SessionIDLen = sidLen
	pos += 1 + sidLen
	if pos+2 > recEnd {
		return nil, ErrNotClientHello
	}

	csLen := int(binary.BigEndian.Uint16(data[pos : pos+2]))
	pos += 2 + csLen
	if pos+1 > recEnd {
		return nil, ErrNotClientHello
	}

	compLen := int(data[pos])
	pos += 1 + compLen
	if pos+2 > recEnd {
		return nil, ErrSNINotFound
	}

	extsLen := int(binary.BigEndian.Uint16(data[pos : pos+2]))
	info.ExtsLenOff = pos
	pos += 2
	info.ExtsStart = pos
	info.ExtsEnd = pos + extsLen
	if info.ExtsEnd > recEnd {
		return nil, ErrNotClientHello
	}

	info.SNIExtStart = -1
	info.PadExtStart = -1

	cur := pos
	for cur+4 <= info.ExtsEnd {
		extType := binary.BigEndian.Uint16(data[cur : cur+2])
		extLen := int(binary.BigEndian.Uint16(data[cur+2 : cur+4]))
		extData := cur + 4
		if extData+extLen > info.ExtsEnd {
			return nil, ErrNotClientHello
		}
		switch extType {
		case 0x0000: // server_name
			if extLen >= 5 {
				listLen := int(binary.BigEndian.Uint16(data[extData : extData+2]))
				if 2+listLen <= extLen && data[extData+2] == 0x00 {
					nameLen := int(binary.BigEndian.Uint16(data[extData+3 : extData+5]))
					nameStart := extData + 5
					if nameStart+nameLen <= extData+extLen {
						info.SNIExtStart = cur
						info.SNIExtLenOff = cur + 2
						info.SNIListLenOff = extData
						info.SNINameLenOff = extData + 3
						info.SNINameStart = nameStart
						info.SNINameEnd = nameStart + nameLen
						info.SNIName = string(data[nameStart : nameStart+nameLen])
					}
				}
			}
		case 0x0015: // padding
			info.PadExtStart = cur
			info.PadExtLenOff = cur + 2
			info.PadDataStart = extData
			info.PadDataLen = extLen
		case 0x0033: // key_share
			info.HasKeyShare = true
		}
		cur = extData + extLen
	}

	if info.SNIExtStart < 0 {
		return nil, ErrSNINotFound
	}
	return info, nil
}

// ValidateSpoofDomain checks that domain is a clean DNS hostname usable as SNI.
func ValidateSpoofDomain(domain string) (string, error) {
	d := strings.TrimSuffix(strings.TrimSpace(strings.ToLower(domain)), ".")
	if len(d) < 3 || len(d) > 253 || !strings.Contains(d, ".") {
		return "", ErrInvalidSpoofName
	}
	for i := 0; i < len(d); i++ {
		c := d[i]
		if !((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' || c == '.') {
			return "", ErrInvalidSpoofName
		}
	}
	return d, nil
}

// BuildDecoyClientHello constructs a fresh TLS ClientHello containing spoofDomain
// as its SNI while preserving the EXACT byte length of realHello.
//
// Preserving exact byte length matches xray-core's decoy222 invariant so both
// same-connection page-swap probes and low-TTL bait flows emit plausible,
// indistinguishable ClientHello sizes on the wire.
func BuildDecoyClientHello(realHello []byte, spoofDomain string) ([]byte, error) {
	cleanSpoof, err := ValidateSpoofDomain(spoofDomain)
	if err != nil {
		return nil, err
	}
	info, err := ParseClientHello(realHello)
	if err != nil {
		return nil, err
	}

	realRecEnd := 5 + int(binary.BigEndian.Uint16(realHello[3:5]))
	delta := len(cleanSpoof) - (info.SNINameEnd - info.SNINameStart)

	// Case 1: Same length or padding extension can absorb delta cleanly.
	if delta == 0 || (info.PadExtStart >= 0 && info.PadDataLen-delta >= 0) {
		return buildSameOrPaddedHello(realHello[:realRecEnd], realHello[realRecEnd:], info, cleanSpoof, delta)
	}

	// Case 2: Spoof domain is shorter than original SNI (delta < 0) and no
	// padding extension exists (or delta > PadDataLen): append a TLS padding
	// extension (0x0015) if -delta >= 4, or expand an existing GREASE/spare
	// extension / build a compact TLS 1.2/1.3 ClientHello padded to exact len.
	if delta < 0 && -delta >= 4 {
		return buildWithAppendedPadding(realHello[:realRecEnd], realHello[realRecEnd:], info, cleanSpoof, -delta-4)
	}

	// Case 3: Spoof domain is longer than original SNI without enough padding
	// space: synthesize a clean standard TLS ClientHello with spoofDomain and
	// pad/fit to len(realHello).
	return buildSyntheticClientHello(len(realHello), cleanSpoof)
}

func buildSameOrPaddedHello(rec, tail []byte, info *ClientHelloInfo, spoof string, delta int) ([]byte, error) {
	out := make([]byte, 0, len(rec)+len(tail))
	// Rebuild record cleanly in case PadDataLen changes.
	buf := make([]byte, len(rec))
	copy(buf, rec)

	// Randomize ClientHello Random and SessionID so DPI cannot correlate bytes.
	_, _ = rand.Read(buf[info.RandomOff : info.RandomOff+32])
	if info.SessionIDLen > 0 {
		_, _ = rand.Read(buf[info.SessionIDOff+1 : info.SessionIDOff+1+info.SessionIDLen])
	}

	if delta == 0 {
		copy(buf[info.SNINameStart:info.SNINameEnd], spoof)
		out = append(out, buf...)
		out = append(out, tail...)
		return out, nil
	}

	// Splice SNI first, then adjust padding extension length.
	newPadLen := info.PadDataLen - delta
	spliced := make([]byte, 0, len(rec))
	spliced = append(spliced, buf[:info.SNINameStart]...)
	spliced = append(spliced, spoof...)
	spliced = append(spliced, buf[info.SNINameEnd:]...)

	// Fix SNI lengths in spliced buffer.
	binary.BigEndian.PutUint16(spliced[info.SNIExtLenOff:info.SNIExtLenOff+2], uint16(5+len(spoof)))
	binary.BigEndian.PutUint16(spliced[info.SNIListLenOff:info.SNIListLenOff+2], uint16(3+len(spoof)))
	binary.BigEndian.PutUint16(spliced[info.SNINameLenOff:info.SNINameLenOff+2], uint16(len(spoof)))

	// Locate padding extension in spliced buffer (shifted by delta if after SNI).
	padOff := info.PadExtStart
	if padOff > info.SNINameStart {
		padOff += delta
	}
	finalRec := make([]byte, 0, len(rec))
	finalRec = append(finalRec, spliced[:padOff+2]...)
	var lenBuf [2]byte
	binary.BigEndian.PutUint16(lenBuf[:], uint16(newPadLen))
	finalRec = append(finalRec, lenBuf[:]...)
	if newPadLen > 0 {
		finalRec = append(finalRec, make([]byte, newPadLen)...)
	}
	finalRec = append(finalRec, spliced[padOff+4+info.PadDataLen:]...)

	out = append(out, finalRec...)
	out = append(out, tail...)
	if len(out) != len(rec)+len(tail) {
		return nil, fmt.Errorf("decoy: internal length mismatch %d != %d", len(out), len(rec)+len(tail))
	}
	return out, nil
}

func buildWithAppendedPadding(rec, tail []byte, info *ClientHelloInfo, spoof string, padDataLen int) ([]byte, error) {
	buf := make([]byte, len(rec))
	copy(buf, rec)
	_, _ = rand.Read(buf[info.RandomOff : info.RandomOff+32])
	if info.SessionIDLen > 0 {
		_, _ = rand.Read(buf[info.SessionIDOff+1 : info.SessionIDOff+1+info.SessionIDLen])
	}

	sniDelta := len(spoof) - (info.SNINameEnd - info.SNINameStart)
	outRec := make([]byte, 0, len(rec))
	outRec = append(outRec, buf[:info.SNINameStart]...)
	outRec = append(outRec, spoof...)
	outRec = append(outRec, buf[info.SNINameEnd:info.ExtsEnd]...)

	// Append 0x0015 padding extension.
	var extHdr [4]byte
	binary.BigEndian.PutUint16(extHdr[0:2], 0x0015)
	binary.BigEndian.PutUint16(extHdr[2:4], uint16(padDataLen))
	outRec = append(outRec, extHdr[:]...)
	if padDataLen > 0 {
		outRec = append(outRec, make([]byte, padDataLen)...)
	}
	outRec = append(outRec, buf[info.ExtsEnd:]...)

	// Update SNI lengths (SNI is always before ExtsEnd).
	binary.BigEndian.PutUint16(outRec[info.SNIExtLenOff:info.SNIExtLenOff+2], uint16(5+len(spoof)))
	binary.BigEndian.PutUint16(outRec[info.SNIListLenOff:info.SNIListLenOff+2], uint16(3+len(spoof)))
	binary.BigEndian.PutUint16(outRec[info.SNINameLenOff:info.SNINameLenOff+2], uint16(len(spoof)))

	// Update Extensions total length (added 4+padDataLen, changed SNI by sniDelta => net 0).
	newExtsLen := (info.ExtsEnd - info.ExtsStart) + sniDelta + 4 + padDataLen
	binary.BigEndian.PutUint16(outRec[info.ExtsLenOff:info.ExtsLenOff+2], uint16(newExtsLen))

	out := make([]byte, 0, len(rec)+len(tail))
	out = append(out, outRec...)
	out = append(out, tail...)
	if len(out) != len(rec)+len(tail) {
		return nil, fmt.Errorf("decoy: internal padded length mismatch %d != %d", len(out), len(rec)+len(tail))
	}
	return out, nil
}

// buildSyntheticClientHello produces a minimal, valid TLS 1.2/1.3 ClientHello
// with SNI=spoof and exact total byte length targetLen using TLS padding (0x0015).
func buildSyntheticClientHello(targetLen int, spoof string) ([]byte, error) {
	// Body without padding:
	//   5 (record hdr) + 4 (hs hdr) + 2 (legacy_version) + 32 (random) +
	//   1 (sid len 0) + 2 (cs len 6) + 6 (3 cipher suites) + 1 (comp len 1) + 1 (null comp) +
	//   2 (exts len) + (4 + 5 + len(spoof)) (SNI) + (4 + 14) (supported_versions + ec_point/alpn minimal)
	var randomBytes [32]byte
	_, _ = rand.Read(randomBytes[:])
	var sidBytes [32]byte
	_, _ = rand.Read(sidBytes[:])

	// Build extensions: SNI + supported_versions (TLS 1.3 + 1.2) + signature_algorithms
	sniExt := make([]byte, 9+len(spoof))
	binary.BigEndian.PutUint16(sniExt[0:2], 0x0000)
	binary.BigEndian.PutUint16(sniExt[2:4], uint16(5+len(spoof)))
	binary.BigEndian.PutUint16(sniExt[4:6], uint16(3+len(spoof)))
	sniExt[6] = 0x00
	binary.BigEndian.PutUint16(sniExt[7:9], uint16(len(spoof)))
	copy(sniExt[9:], spoof)

	supVerExt := []byte{0x00, 0x2b, 0x00, 0x05, 0x04, 0x03, 0x04, 0x03, 0x03}

	baseBodyLen := 2 + 32 + 1 + 32 + 2 + 6 + 2 + 2 + len(sniExt) + len(supVerExt)
	baseTotal := 5 + 4 + baseBodyLen
	if targetLen < baseTotal {
		// Retry without 32-byte session ID if targetLen is very small.
		sidBytes = [32]byte{}
		baseBodyLen = 2 + 32 + 1 + 2 + 6 + 2 + 2 + len(sniExt) + len(supVerExt)
		baseTotal = 5 + 4 + baseBodyLen
		if targetLen < baseTotal {
			return nil, fmt.Errorf("decoy: ClientHello (%d bytes) too short for spoof SNI %q", targetLen, spoof)
		}
		return assembleSynthetic(targetLen, randomBytes[:], nil, sniExt, supVerExt), nil
	}
	return assembleSynthetic(targetLen, randomBytes[:], sidBytes[:], sniExt, supVerExt), nil
}

func assembleSynthetic(targetLen int, random, sid, sniExt, supVerExt []byte) []byte {
	baseBodyLen := 2 + len(random) + 1 + len(sid) + 2 + 6 + 2 + 2 + len(sniExt) + len(supVerExt)
	rem := targetLen - (5 + 4 + baseBodyLen)
	var padExt []byte
	if rem >= 4 {
		padExt = make([]byte, rem)
		binary.BigEndian.PutUint16(padExt[0:2], 0x0015)
		binary.BigEndian.PutUint16(padExt[2:4], uint16(rem-4))
	} else if rem > 0 {
		if len(sid)+rem <= 32 {
			extra := make([]byte, rem)
			_, _ = rand.Read(extra)
			sid = append(sid, extra...)
			rem = 0
		} else if len(sid) >= 4-rem {
			sid = sid[:len(sid)-(4-rem)]
			padExt = []byte{0x00, 0x15, 0x00, 0x00}
			rem = 0
		}
	}

	extsLen := len(sniExt) + len(supVerExt) + len(padExt)
	hsLen := 2 + len(random) + 1 + len(sid) + 2 + 6 + 2 + 2 + extsLen
	recLen := 4 + hsLen

	out := make([]byte, 0, targetLen)
	// TLS record header: Handshake (0x16), TLS 1.0 legacy (0x03 0x01)
	out = append(out, 0x16, 0x03, 0x01, byte(recLen>>8), byte(recLen))
	// Handshake header: ClientHello (0x01) + 24-bit length
	out = append(out, 0x01, byte(hsLen>>16), byte(hsLen>>8), byte(hsLen))
	// Client version TLS 1.2 (0x03 0x03)
	out = append(out, 0x03, 0x03)
	out = append(out, random...)
	out = append(out, byte(len(sid)))
	out = append(out, sid...)
	// Cipher suites (3): TLS_AES_128_GCM_SHA256, TLS_CHACHA20_POLY1305_SHA256, TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256
	out = append(out, 0x00, 0x06, 0x13, 0x01, 0x13, 0x03, 0xc0, 0x2f)
	// Compression methods: 1 (null)
	out = append(out, 0x01, 0x00)
	// Extensions length
	out = append(out, byte(extsLen>>8), byte(extsLen))
	out = append(out, sniExt...)
	out = append(out, supVerExt...)
	out = append(out, padExt...)
	_ = rem
	return out
}

// BuildDecoyHTTPRequest builds a benign GET / HTTP/1.1 request to spoofDomain
// padded with X-Padding to match targetLen bytes for plain-HTTP decoy paths.
func BuildDecoyHTTPRequest(targetLen int, spoofDomain string) ([]byte, error) {
	clean, err := ValidateSpoofDomain(spoofDomain)
	if err != nil {
		return nil, err
	}
	base := fmt.Sprintf("GET / HTTP/1.1\r\nHost: %s\r\nUser-Agent: curl/8.0\r\nAccept: */*\r\n\r\n", clean)
	if len(base) == targetLen {
		return []byte(base), nil
	}
	if len(base) > targetLen {
		return nil, fmt.Errorf("decoy: HTTP payload (%d B) shorter than minimal decoy (%d B)", targetLen, len(base))
	}
	hdrPrefix := fmt.Sprintf("GET / HTTP/1.1\r\nHost: %s\r\nX-Pad: ", clean)
	hdrSuffix := "\r\n\r\n"
	need := targetLen - len(hdrPrefix) - len(hdrSuffix)
	if need < 0 {
		return nil, fmt.Errorf("decoy: HTTP payload (%d B) too short", targetLen)
	}
	out := make([]byte, 0, targetLen)
	out = append(out, hdrPrefix...)
	for i := 0; i < need; i++ {
		out = append(out, 'a')
	}
	out = append(out, hdrSuffix...)
	return out, nil
}
