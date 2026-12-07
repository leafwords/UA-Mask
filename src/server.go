package main

import (
	"context"
	"fmt"
	"io"
	"net"
	"time"

	"github.com/sirupsen/logrus"
)

type Server struct {
	config  *Config
	handler *HTTPHandler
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

	if s.config.PoolSize > 0 {
		// --- Worker Pool 模式 ---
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
	s.handler.stats.AddActiveConnections(1)
	clientIOConn := wrapIdleConn(clientConn, s.config.IdleTimeout)
	defer func() {
		s.handler.stats.AddActiveConnections(^uint64(0)) // 减 1
		_ = clientIOConn.Close()
	}()

	originalDst, err := getOriginalDst(clientConn)
	if err != nil {
		logrus.Debugf("[server] Failed to get original destination: %v", err)
		return
	}

	destAddrPort := originalDst.String()
	clientAddr := clientConn.RemoteAddr()

	logrus.Debugf("[server] Connection: %s -> %s (original: %s)",
		clientAddr.String(),
		clientConn.LocalAddr().String(),
		destAddrPort)

	clientConn.SetKeepAlive(true)
	clientConn.SetKeepAlivePeriod(3 * time.Minute)

	dialer := net.Dialer{
		Timeout:   30 * time.Second,
		KeepAlive: 3 * time.Minute,
	}
	serverConn, err := dialer.Dial("tcp", destAddrPort)
	if err != nil {
		logrus.Debugf("[server] Failed to connect to %s: %v", destAddrPort, err)
		return
	}
	serverIOConn := wrapIdleConn(serverConn, s.config.IdleTimeout)
	defer serverIOConn.Close()

	done := make(chan struct{}, 2)

	// 客户端 -> 服务器 (调用 handler 修改 UA)
	go func() {
		if tcpConn, ok := serverConn.(*net.TCPConn); ok {
			defer tcpConn.CloseWrite()
		}
		s.handler.ModifyAndForward(serverIOConn, clientIOConn, destAddrPort, originalDst.IP.String(), originalDst.Port)
		done <- struct{}{}
	}()

	// 服务器 -> 客户端 (直接转发)
	go func() {
		defer clientConn.CloseWrite()
		_, _ = io.Copy(clientIOConn, serverIOConn)
		done <- struct{}{}
	}()

	<-done
	<-done
}
