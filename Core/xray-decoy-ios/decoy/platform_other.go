//go:build !darwin

package decoy

import (
	"context"
	"net"
	"time"
)

func sendBaitLowTTL(cache *TTLCache, remoteAddr string, decoyHello []byte, explicitTTL int, timeout time.Duration) (hopCount int, usedTTL int, err error) {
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
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	d := net.Dialer{Timeout: timeout}
	conn, err := d.DialContext(ctx, "tcp", remoteAddr)
	if err != nil {
		return hopCount, usedTTL, err
	}
	defer conn.Close()
	_ = conn.SetWriteDeadline(time.Now().Add(timeout))
	_, err = conn.Write(decoyHello)
	time.Sleep(10 * time.Millisecond)
	return hopCount, usedTTL, err
}

func trySendfileSameConn(conn net.Conn, cache *TTLCache, remoteAddr string, decoyHello, realHello []byte, explicitTTL int, timeout time.Duration) (bool, int, int, error) {
	return false, 0, 0, nil
}
