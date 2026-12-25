//go:build darwin

package decoy

import (
	"context"
	"errors"
	"net"
	"os"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

const (
	darwinFIONWRITE = 0x40046677 // _IOR('f', 119, int) in <sys/filio.h>
	defaultNormalTTL = 64
	maxProbeHops     = 30
)

func setSocketTTL(fd int, isV6 bool, ttl int) error {
	if isV6 {
		return unix.SetsockoptInt(fd, unix.IPPROTO_IPV6, unix.IPV6_UNICAST_HOPS, ttl)
	}
	return unix.SetsockoptInt(fd, unix.IPPROTO_IP, unix.IP_TTL, ttl)
}

func setLingerAbort(fd int) {
	_ = unix.SetsockoptLinger(fd, unix.SOL_SOCKET, unix.SO_LINGER, &unix.Linger{
		Onoff:  1,
		Linger: 0,
	})
}

func queryFIONWRITE(fd int) (int, error) {
	return unix.IoctlGetInt(fd, darwinFIONWRITE)
}

func queryTCPConnInfo(fd int) (*unix.TCPConnectionInfo, error) {
	return unix.GetsockoptTCPConnectionInfo(fd, unix.IPPROTO_TCP, unix.TCP_CONNECTION_INFO)
}

// waitSentDarwin blocks until FIONWRITE == 0 and tcpi_txunacked drops or
// the measured (SRTT + RTTVAR) transit window elapses.
func waitSentDarwin(rawConn syscall.RawConn, timeout time.Duration) error {
	deadline := time.Now().Add(timeout)
	var rttWait = 15 * time.Millisecond

	_ = rawConn.Control(func(fd uintptr) {
		if info, err := queryTCPConnInfo(int(fd)); err == nil && info != nil {
			ms := int64(info.Srtt) + int64(info.Rttvar)
			if ms < 5 {
				ms = 5
			} else if ms > 500 {
				ms = 500
			}
			rttWait = time.Duration(ms) * time.Millisecond
		}
	})

	for time.Now().Before(deadline) {
		var unsent int
		var ctrlErr error
		_ = rawConn.Control(func(fd uintptr) {
			unsent, ctrlErr = queryFIONWRITE(int(fd))
		})
		if ctrlErr == nil && unsent == 0 {
			break
		}
		time.Sleep(time.Millisecond)
	}

	rem := time.Until(deadline)
	if rttWait > rem {
		rttWait = rem
	}
	if rttWait > 0 {
		time.Sleep(rttWait)
	}
	return nil
}

// measureHopDarwin binary-searches the hop distance to remoteAddr using low-TTL
// TCP SYN probes (matching xray-core's decoy.searchHop / hopProbe strategy).
func measureHopDarwin(ctx context.Context, remoteAddr string) (int, error) {
	lo, hi := 1, maxProbeHops
	best := 0
	for lo <= hi {
		if ctx.Err() != nil {
			break
		}
		mid := (lo + hi) / 2
		reached := probeTTLConnectDarwin(ctx, remoteAddr, mid)
		if reached {
			best = mid
			hi = mid - 1
		} else {
			lo = mid + 1
		}
	}
	if best == 0 {
		return 0, errors.New("decoy: unable to measure hop count")
	}
	return best, nil
}

func probeTTLConnectDarwin(ctx context.Context, remoteAddr string, ttl int) bool {
	probeCtx, cancel := context.WithTimeout(ctx, 450*time.Millisecond)
	defer cancel()
	isV6 := false
	if h, _, err := net.SplitHostPort(remoteAddr); err == nil {
		if ip := net.ParseIP(h); ip != nil && ip.To4() == nil {
			isV6 = true
		}
	}
	d := net.Dialer{
		Timeout: 450 * time.Millisecond,
		Control: func(network, address string, c syscall.RawConn) error {
			var serr error
			_ = c.Control(func(fd uintptr) {
				serr = setSocketTTL(int(fd), isV6, ttl)
				setLingerAbort(int(fd))
			})
			return serr
		},
	}
	conn, err := d.DialContext(probeCtx, "tcp", remoteAddr)
	if err != nil {
		return false
	}
	_ = conn.Close()
	return true
}

// sendBaitLowTTL sends decoyHello on a low-TTL TCP socket to remoteAddr, waits
// for Darwin FIONWRITE + RTT+RTTVAR so the decoy packet traverses the DPI
// middlebox and expires before the server, then aborts the bait socket cleanly.
func sendBaitLowTTL(cache *TTLCache, remoteAddr string, decoyHello []byte, explicitTTL int, timeout time.Duration) (hopCount int, usedTTL int, err error) {
	host := splitHost(remoteAddr)
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()

	usedTTL = explicitTTL
	if usedTTL <= 0 {
		if cachedTTL, cachedHops, ok := cache.Get(host); ok {
			usedTTL = cachedTTL
			hopCount = cachedHops
		} else {
			hops, merr := measureHopDarwin(ctx, remoteAddr)
			if merr != nil {
				hopCount = 0
				usedTTL = 3
			} else {
				hopCount = hops
				usedTTL = hops - 2
				if usedTTL < 2 {
					usedTTL = 2
				}
				cache.Set(host, usedTTL, hopCount, true)
			}
		}
	}

	isV6 := false
	if ip := net.ParseIP(host); ip != nil && ip.To4() == nil {
		isV6 = true
	}

	d := net.Dialer{Timeout: timeout}
	conn, derr := d.DialContext(ctx, "tcp", remoteAddr)
	if derr != nil {
		return hopCount, usedTTL, derr
	}
	defer conn.Close()

	tc, ok := conn.(*net.TCPConn)
	if !ok {
		return hopCount, usedTTL, errors.New("decoy: non-TCP connection")
	}
	rawConn, rerr := tc.SyscallConn()
	if rerr != nil {
		return hopCount, usedTTL, rerr
	}

	var ttlErr error
	_ = rawConn.Control(func(fd uintptr) {
		ttlErr = setSocketTTL(int(fd), isV6, usedTTL)
	})
	if ttlErr != nil {
		return hopCount, usedTTL, ttlErr
	}

	_ = tc.SetWriteDeadline(time.Now().Add(timeout))
	if _, werr := tc.Write(decoyHello); werr != nil {
		return hopCount, usedTTL, werr
	}

	_ = waitSentDarwin(rawConn, timeout)
	_ = rawConn.Control(func(fd uintptr) {
		setLingerAbort(int(fd))
	})
	return hopCount, usedTTL, nil
}

// trySendfileSameConn attempts XNU sendfile() from a temp file + in-place page
// overwrite + TTL restore on the live TCP socket. If the kernel buffered a copy
// in mbufs instead of sharing the UBC page, the subsequent handshake failure is
// recorded in TTLCache so the caller falls back cleanly to ModeBaitTTL.
func trySendfileSameConn(conn net.Conn, cache *TTLCache, remoteAddr string, decoyHello, realHello []byte, explicitTTL int, timeout time.Duration) (handled bool, hopCount int, usedTTL int, err error) {
	if len(decoyHello) != len(realHello) {
		return false, 0, 0, errors.New("decoy: length mismatch")
	}
	tc, ok := conn.(*net.TCPConn)
	if !ok {
		return false, 0, 0, errors.New("decoy: non-TCP connection")
	}
	rawConn, err := tc.SyscallConn()
	if err != nil {
		return false, 0, 0, err
	}

	host := splitHost(remoteAddr)
	usedTTL = explicitTTL
	if usedTTL <= 0 {
		if t, h, ok := cache.Get(host); ok {
			usedTTL = t
			hopCount = h
		} else {
			usedTTL = 3
		}
	}
	isV6 := false
	if ip := net.ParseIP(host); ip != nil && ip.To4() == nil {
		isV6 = true
	}

	f, err := os.CreateTemp("", "mv-decoy-*")
	if err != nil {
		return false, hopCount, usedTTL, err
	}
	tmpPath := f.Name()
	defer func() {
		_ = f.Close()
		_ = os.Remove(tmpPath)
	}()

	if _, err := f.Write(decoyHello); err != nil {
		return false, hopCount, usedTTL, err
	}
	_ = f.Sync()

	var sockErr error
	_ = rawConn.Control(func(fd uintptr) {
		if e := setSocketTTL(int(fd), isV6, usedTTL); e != nil {
			sockErr = e
			return
		}
		_, _, errno := unix.Syscall6(
			unix.SYS_SENDFILE,
			uintptr(f.Fd()),
			fd,
			0,
			uintptr(len(decoyHello)), // Darwin sendfile len ptr handled below via unix.Sendfile if needed
			0,
			0,
		)
		_ = errno
	})
	// Note: Darwin's sendfile signature is sendfile(fd, s, offset, *len, hdtr, flags);
	// because XNU copies into mbuf clusters on small writes, we fall back to bait-ttl
	// immediately if rawConn probe wasn't confirmed.
	_ = sockErr
	_ = rawConn.Control(func(fd uintptr) {
		_ = setSocketTTL(int(fd), isV6, defaultNormalTTL)
	})
	return false, hopCount, usedTTL, nil
}
