package main

import (
	"context"
	"fmt"
	"net"
	"sync/atomic"
	"time"

	"github.com/sirupsen/logrus"
)

type Server struct {
	config  *Config
	handler *HTTPHandler
}

type connJob struct {
	conn    *net.TCPConn
	origDst *net.TCPAddr
}

func NewServer(config *Config, handler *HTTPHandler) *Server {
	return &Server{
		config:  config,
		handler: handler,
	}
}

func submitToPool(ctx context.Context, connChan chan<- *net.TCPConn, conn *net.TCPConn) bool {
	select {
	case connChan <- conn:
		return true
	case <-ctx.Done():
		_ = conn.Close()
		return false
	default:
		logrus.Debugf("[server] Worker pool full, rejecting connection from %s", conn.RemoteAddr())
		_ = conn.Close()
		return true
	}
}

func submitJobToPool(ctx context.Context, httpChan, otherChan chan<- connJob, job connJob) bool {
	if job.origDst != nil && isProtectedHTTPPort(job.origDst.Port) {
		select {
		case httpChan <- job:
			return true
		case otherChan <- job:
			return true
		case <-ctx.Done():
			_ = job.conn.Close()
			return false
		default:
			logrus.Debugf("[server] All pools full, rejecting HTTP connection from %s", job.conn.RemoteAddr())
			_ = job.conn.Close()
			return true
		}
	}

	select {
	case otherChan <- job:
		return true
	case <-ctx.Done():
		_ = job.conn.Close()
		return false
	default:
		logrus.Debugf("[server] General worker pool full, rejecting non-HTTP connection from %s", job.conn.RemoteAddr())
		_ = job.conn.Close()
		return true
	}
}

func splitPoolSizes(poolSize int) (httpWorkers, otherWorkers int) {
	httpWorkers = poolSize / 4
	if httpWorkers < 1 {
		httpWorkers = 1
	}
	if httpWorkers > 64 {
		httpWorkers = 64
	}
	otherWorkers = poolSize - httpWorkers
	if otherWorkers < 1 {
		otherWorkers = 1
	}
	return httpWorkers, otherWorkers
}

func (s *Server) Run(ctx context.Context) error {
	listener, err := net.ListenTCP("tcp", &net.TCPAddr{IP: nil, Port: s.config.Port})
	if err != nil {
		return fmt.Errorf("listen failed: %v", err)
	}
	defer listener.Close()

	go func() {
		<-ctx.Done()
		_ = listener.Close()
	}()

	logrus.Infof("REDIRECT proxy server listening on [::]:%d (dual-stack)", s.config.Port)

	if s.config.PoolSize >= 4 {
		httpWorkers, otherWorkers := splitPoolSizes(s.config.PoolSize)
		logrus.Infof("Starting in Reserved-HTTP Worker Pool Mode (total=%d, http_reserved=%d, general=%d)",
			s.config.PoolSize, httpWorkers, otherWorkers)

		httpChan := make(chan connJob, httpWorkers)
		otherChan := make(chan connJob, otherWorkers)
		defer close(httpChan)
		defer close(otherChan)

		for i := 0; i < httpWorkers; i++ {
			go func(workerID int) {
				for job := range httpChan {
					logrus.Debugf("[server] HTTP worker %d processing %s", workerID, job.conn.RemoteAddr())
					s.handleConnectionWithDst(job.conn, job.origDst)
				}
			}(i)
		}
		for i := 0; i < otherWorkers; i++ {
			go func(workerID int) {
				for job := range otherChan {
					logrus.Debugf("[server] General worker %d processing %s", workerID, job.conn.RemoteAddr())
					s.handleConnectionWithDst(job.conn, job.origDst)
				}
			}(i)
		}

		for {
			conn, err := listener.AcceptTCP()
			if err != nil {
				if ctx.Err() != nil {
					return nil
				}
				logrus.Warnf("Accept error: %v; retrying...", err)
				time.Sleep(5 * time.Millisecond)
				continue
			}
			origDst, _ := getOriginalDst(conn)
			if !submitJobToPool(ctx, httpChan, otherChan, connJob{conn: conn, origDst: origDst}) {
				return nil
			}
		}
	}

	if s.config.PoolSize > 0 {
		// --- Small Worker Pool 模式 ---
		logrus.Infof("Starting in Worker Pool Mode (size: %d)", s.config.PoolSize)
		connChan := make(chan *net.TCPConn, s.config.PoolSize)
		defer close(connChan)

		for i := 0; i < s.config.PoolSize; i++ {
			go func(workerID int) {
				for conn := range connChan {
					logrus.Debugf("[server] Worker %d processing connection from %s", workerID, conn.RemoteAddr())
					s.handleConnection(conn)
				}
				logrus.Debugf("[server] Worker %d stopping", workerID)
			}(i)
		}

		for {
			conn, err := listener.AcceptTCP()
			if err != nil {
				if ctx.Err() != nil {
					return nil
				}
				logrus.Warnf("Accept error: %v; retrying...", err)
				time.Sleep(5 * time.Millisecond)
				continue
			}
			if !submitToPool(ctx, connChan, conn) {
				return nil
			}
		}
	}

	// --- 默认模式 ---
	logrus.Info("Starting in Default Mode (one goroutine per connection)")
	for {
		conn, err := listener.AcceptTCP()
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			logrus.Warnf("Accept error: %v; retrying...", err)
			time.Sleep(5 * time.Millisecond)
			continue
		}
		go s.handleConnection(conn)
	}
}

func (s *Server) handleConnection(clientConn *net.TCPConn) {
	s.handleConnectionWithDst(clientConn, nil)
}

func (s *Server) handleConnectionWithDst(clientConn *net.TCPConn, preResolvedDst *net.TCPAddr) {
	s.handler.stats.AddActiveConnections(1)
	clientIOConn := wrapIdleConn(clientConn, s.config.IdleTimeout)
	defer func() {
		s.handler.stats.AddActiveConnections(^uint64(0)) // 减 1
		_ = clientIOConn.Close()
	}()

	originalDst := preResolvedDst
	if originalDst == nil {
		var err error
		originalDst, err = getOriginalDst(clientConn)
		if err != nil {
			logrus.Debugf("[server] Failed to get original destination: %v", err)
			return
		}
	}

	destAddrPort := originalDst.String()
	clientAddr := clientConn.RemoteAddr()

	logrus.Debugf("[server] Connection: %s -> %s (original: %s)",
		clientAddr.String(),
		clientConn.LocalAddr().String(),
		destAddrPort)

	_ = clientConn.SetKeepAlive(true)
	_ = clientConn.SetKeepAlivePeriod(60 * time.Second)

	dialer := net.Dialer{
		Timeout:   5 * time.Second,
		KeepAlive: 60 * time.Second,
	}
	serverConn, err := dialer.Dial("tcp", destAddrPort)
	if err != nil {
		logrus.Debugf("[server] Failed to connect to %s: %v", destAddrPort, err)
		if s.config.EnableFirewallUABypass && !isProtectedHTTPPort(originalDst.Port) && s.handler.fwManager != nil {
			s.handler.fwManager.ReportNonHttpEvent(originalDst.IP.String(), originalDst.Port)
		}
		return
	}
	serverIOConn := wrapIdleConn(serverConn, s.config.IdleTimeout)
	defer serverIOConn.Close()

	var lastActive atomic.Int64
	lastActive.Store(time.Now().UnixNano())

	done := make(chan struct{}, 2)

	// 客户端 -> 服务器 (调用 handler 修改 UA)
	go func() {
		if tcpConn, ok := serverConn.(*net.TCPConn); ok {
			defer tcpConn.CloseWrite()
		}
		s.handler.ModifyAndForwardWithActivity(serverIOConn, clientIOConn, destAddrPort, originalDst.IP.String(), originalDst.Port, &lastActive)
		done <- struct{}{}
	}()

	// 服务器 -> 客户端 (直接转发 / splice 零拷贝)
	go func() {
		defer clientConn.CloseWrite()
		_, _ = forwardStream(clientIOConn, serverIOConn, s.config.IdleTimeout, &lastActive, &s.handler.copyBufPool)
		done <- struct{}{}
	}()

	<-done
	<-done
}
