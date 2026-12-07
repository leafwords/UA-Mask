package main

import (
	"net"
	"sync"
	"sync/atomic"
	"time"
)

const defaultIdleTimeout = 5 * time.Minute

type idleConn struct {
	net.Conn
	timeout  time.Duration
	start    time.Time
	lastSeen atomic.Int64
	stop     chan struct{}
	once     sync.Once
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
	c := &idleConn{
		Conn:    conn,
		timeout: timeout,
		start:   time.Now(),
		stop:    make(chan struct{}),
	}
	c.lastSeen.Store(0)
	_ = conn.SetDeadline(time.Now().Add(timeout))
	go c.watch(clampIdleTick(timeout, tick))
	return c
}

func (c *idleConn) touch() {
	elapsed := int64(time.Since(c.start))
	if elapsed < 0 {
		elapsed = 0
	}
	c.lastSeen.Store(elapsed)
}

func (c *idleConn) idle() time.Duration {
	elapsed := time.Since(c.start)
	if elapsed < 0 {
		elapsed = 0
	}
	last := time.Duration(c.lastSeen.Load())
	if elapsed < last {
		return 0
	}
	return elapsed - last
}

func (c *idleConn) watch(tick time.Duration) {
	ticker := time.NewTicker(tick)
	defer ticker.Stop()

	for {
		select {
		case <-c.stop:
			return
		case <-ticker.C:
			idleDur := c.idle()
			if idleDur >= c.timeout {
				_ = c.Conn.SetDeadline(time.Now())
				return
			}
			_ = c.Conn.SetDeadline(time.Now().Add(c.timeout - idleDur))
		}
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

func (c *idleConn) Close() error {
	var err error
	c.once.Do(func() {
		close(c.stop)
		err = c.Conn.Close()
	})
	return err
}
