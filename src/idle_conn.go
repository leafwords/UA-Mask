package main

import (
	"io"
	"net"
	"sync"
	"sync/atomic"
	"time"
)

const (
	defaultIdleTimeout = 90 * time.Second
	spliceChunkSize    = 256 * 1024
)

type idleConn struct {
	net.Conn
	timeout      time.Duration
	refreshEvery time.Duration
	lastDeadline atomic.Int64
}

func clampIdleTick(timeout, tick time.Duration) time.Duration {
	if tick <= 0 {
		tick = timeout / 3
	}
	if timeout > 2 {
		maxTick := (timeout - 1) / 2
		if tick > maxTick {
			tick = maxTick
		}
	}
	if tick < 1 {
		tick = 1
	}
	return tick
}

func wrapIdleConn(conn net.Conn, timeout time.Duration) net.Conn {
	return wrapIdleConnWithTick(conn, timeout, 0)
}

func wrapIdleConnWithTick(conn net.Conn, timeout, tick time.Duration) net.Conn {
	if conn == nil || timeout <= 0 {
		return conn
	}
	refreshEvery := clampIdleTick(timeout, tick)
	if timeout >= 2*time.Second && refreshEvery > 10*time.Second {
		refreshEvery = 10 * time.Second
	} else if timeout < 2*time.Second {
		refreshEvery = 0
	}
	now := time.Now()
	c := &idleConn{
		Conn:         conn,
		timeout:      timeout,
		refreshEvery: refreshEvery,
	}
	c.lastDeadline.Store(now.UnixNano())
	_ = conn.SetDeadline(now.Add(timeout))
	return c
}

func (c *idleConn) Underlying() net.Conn {
	return c.Conn
}

func (c *idleConn) touch() {
	if c.timeout <= 0 {
		return
	}
	now := time.Now()
	nowNano := now.UnixNano()
	last := c.lastDeadline.Load()
	if c.refreshEvery > 0 && nowNano-last < int64(c.refreshEvery) {
		return
	}
	if c.lastDeadline.CompareAndSwap(last, nowNano) {
		_ = c.Conn.SetDeadline(now.Add(c.timeout))
	}
}

func (c *idleConn) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	if n > 0 {
		c.touch()
	}
	return n, err
}

func (c *idleConn) Write(p []byte) (int, error) {
	n, err := c.Conn.Write(p)
	if n > 0 {
		c.touch()
	}
	return n, err
}

func unwrapTCPConn(c net.Conn) (*net.TCPConn, bool) {
	if c == nil {
		return nil, false
	}
	if ic, ok := c.(*idleConn); ok {
		c = ic.Underlying()
	}
	tc, ok := c.(*net.TCPConn)
	return tc, ok
}

// forwardStream forwards bytes from src to dst without per-connection heap allocations.
// When both endpoints are *net.TCPConn, it chunks transfers via (*net.TCPConn).ReadFrom
// over io.LimitReader so Linux Go uses splice(2) zero-copy while still enforcing idleTimeout.
func forwardStream(dst, src net.Conn, idleTimeout time.Duration, lastActive *atomic.Int64, copyBufPool *sync.Pool) (int64, error) {
	if dstTCP, ok1 := unwrapTCPConn(dst); ok1 {
		if srcTCP, ok2 := unwrapTCPConn(src); ok2 {
			var total int64
			for {
				if idleTimeout > 0 {
					dl := time.Now().Add(idleTimeout)
					_ = srcTCP.SetReadDeadline(dl)
					_ = dstTCP.SetWriteDeadline(dl)
				}
				n, err := dstTCP.ReadFrom(io.LimitReader(srcTCP, spliceChunkSize))
				if n > 0 {
					total += n
					if lastActive != nil {
						lastActive.Store(time.Now().UnixNano())
					}
				}
				if err == nil {
					if n == 0 {
						return total, nil
					}
					continue
				}
				if ne, ok := err.(net.Error); ok && ne.Timeout() {
					if idleTimeout > 0 && (n > 0 || (lastActive != nil && time.Since(time.Unix(0, lastActive.Load())) < idleTimeout)) {
						continue
					}
					return total, err
				}
				return total, err
			}
		}
	}

	var bufPtr *[]byte
	if copyBufPool != nil {
		if v := copyBufPool.Get(); v != nil {
			bufPtr = v.(*[]byte)
		}
	}
	if bufPtr == nil {
		b := make([]byte, 8192)
		bufPtr = &b
	} else {
		defer copyBufPool.Put(bufPtr)
	}
	buf := *bufPtr

	var total int64
	for {
		if idleTimeout > 0 {
			dl := time.Now().Add(idleTimeout)
			_ = src.SetReadDeadline(dl)
			_ = dst.SetWriteDeadline(dl)
		}
		nr, rerr := src.Read(buf)
		if nr > 0 {
			if lastActive != nil {
				lastActive.Store(time.Now().UnixNano())
			}
			nw, werr := dst.Write(buf[:nr])
			if nw > 0 {
				total += int64(nw)
			}
			if werr != nil {
				return total, werr
			}
			if nw != nr {
				return total, io.ErrShortWrite
			}
		}
		if rerr != nil {
			if ne, ok := rerr.(net.Error); ok && ne.Timeout() {
				if idleTimeout > 0 && lastActive != nil && time.Since(time.Unix(0, lastActive.Load())) < idleTimeout {
					continue
				}
			}
			if rerr == io.EOF {
				return total, nil
			}
			return total, rerr
		}
	}
}
