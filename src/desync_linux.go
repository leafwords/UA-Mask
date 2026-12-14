//go:build linux

package main

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"

	nfq "github.com/florianl/go-nfqueue/v2"
	"github.com/sirupsen/logrus"
)

const ipv6HdrInclOpt = 36

type DesyncManager struct {
	cfg *Config

	reorderNf     *nfq.Nfqueue
	reorderCancel context.CancelFunc
	reorderChans  []chan nfq.Attribute

	injectNf     *nfq.Nfqueue
	injectCancel context.CancelFunc
	injectChans  []chan nfq.Attribute

	rawFD4     int
	rawFD6     int
	randomData [64]byte

	reorderCount atomic.Uint64
	injectCount  atomic.Uint64
	wg           sync.WaitGroup

	reorderBufPool sync.Pool
	injectBufPool  sync.Pool
}

func StartDesyncManager(cfg *Config) (*DesyncManager, error) {
	if !cfg.DesyncReorder && !cfg.DesyncInject {
		return nil, nil
	}

	m := &DesyncManager{
		cfg:    cfg,
		rawFD4: -1,
		rawFD6: -1,
		reorderBufPool: sync.Pool{
			New: func() any {
				b := make([]byte, 0, 1600)
				return &b
			},
		},
		injectBufPool: sync.Pool{
			New: func() any {
				b := make([]byte, 0, 128)
				return &b
			},
		},
	}

	if cfg.DesyncReorder {
		qNum := uint16(cfg.DesyncReorderQueue)
		nf, cancel, chans, err := m.startQueue(qNum, 1600, 2, m.handleReorder)
		if err != nil {
			_ = m.Close()
			return nil, fmt.Errorf("desync reorder queue %d: %w", qNum, err)
		}
		m.reorderNf = nf
		m.reorderCancel = cancel
		m.reorderChans = chans
	}

	if cfg.DesyncInject {
		fd4, err := openRawSocket(syscall.AF_INET)
		if err != nil {
			_ = m.Close()
			return nil, fmt.Errorf("desync raw ipv4 socket: %w", err)
		}
		m.rawFD4 = fd4

		if cfg.EnableIPv6 {
			fd6, err6 := openRawSocket(syscall.AF_INET6)
			if err6 != nil {
				logrus.Warnf("[Desync] IPv6 raw socket init failed (IPv4 inject continues): %v", err6)
			} else {
				_ = syscall.SetsockoptInt(fd6, syscall.IPPROTO_IPV6, ipv6HdrInclOpt, 1)
				m.rawFD6 = fd6
			}
		}

		if _, err := rand.Read(m.randomData[:]); err != nil {
			for i := range m.randomData {
				m.randomData[i] = byte('A' + (i % 26))
			}
		}

		qNum := uint16(cfg.DesyncInjectQueue)
		nf, cancel, chans, err := m.startQueue(qNum, 256, 2, m.handleInject)
		if err != nil {
			_ = m.Close()
			return nil, fmt.Errorf("desync inject queue %d: %w", qNum, err)
		}
		m.injectNf = nf
		m.injectCancel = cancel
		m.injectChans = chans
	}

	logrus.Infof("[Desync] active: %s", m.Status())
	return m, nil
}

func openRawSocket(family int) (int, error) {
	fd, err := syscall.Socket(family, syscall.SOCK_RAW, syscall.IPPROTO_RAW)
	if err != nil {
		return -1, err
	}
	if err := syscall.SetsockoptInt(fd, syscall.SOL_SOCKET, syscall.SO_MARK, DesyncInjectMark); err != nil {
		_ = syscall.Close(fd)
		return -1, err
	}
	if err := syscall.SetsockoptInt(fd, syscall.SOL_SOCKET, syscall.SO_PRIORITY, 7); err != nil {
		logrus.Debugf("[Desync] setsockopt SO_PRIORITY failed: %v", err)
	}
	if err := syscall.SetsockoptInt(fd, syscall.SOL_SOCKET, syscall.SO_RCVBUF, 128); err != nil {
		logrus.Debugf("[Desync] setsockopt SO_RCVBUF failed: %v", err)
	}
	return fd, nil
}

func (m *DesyncManager) startQueue(queueNum uint16, maxPacketLen uint32, workers int, fn func(*nfq.Nfqueue, nfq.Attribute)) (*nfq.Nfqueue, context.CancelFunc, []chan nfq.Attribute, error) {
	nfCfg := nfq.Config{
		NfQueue:      queueNum,
		MaxQueueLen:  256,
		MaxPacketLen: maxPacketLen,
		Copymode:     nfq.NfQnlCopyPacket,
	}
	nf, err := nfq.Open(&nfCfg)
	if err != nil {
		return nil, nil, nil, err
	}
	if err := nf.Con.SetReadBuffer(256 * 1024); err != nil {
		logrus.Debugf("[Desync] nf.Con.SetReadBuffer failed: %v", err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	chans := make([]chan nfq.Attribute, workers)
	for i := 0; i < workers; i++ {
		ch := make(chan nfq.Attribute, 64)
		chans[i] = ch
		m.wg.Add(1)
		go func(c <-chan nfq.Attribute) {
			defer m.wg.Done()
			for attr := range c {
				fn(nf, attr)
			}
		}(ch)
	}

	err = nf.RegisterWithErrorFunc(ctx,
		func(a nfq.Attribute) int {
			if a.PacketID == nil {
				return 0
			}
			idx := int(*a.PacketID) % workers
			select {
			case chans[idx] <- a:
			default:
				_ = nf.SetVerdict(*a.PacketID, nfq.NfAccept)
			}
			return 0
		},
		func(e error) int {
			if errors.Is(ctx.Err(), context.Canceled) {
				return 0
			}
			if strings.Contains(e.Error(), "no buffer space available") {
				logrus.Debugf("[Desync] nfqueue(%d) rcvbuf drop: %v", queueNum, e)
			} else {
				logrus.Warnf("[Desync] nfqueue(%d) error: %v", queueNum, e)
			}
			return 0
		},
	)
	if err != nil {
		cancel()
		for _, ch := range chans {
			close(ch)
		}
		_ = nf.Close()
		return nil, nil, nil, err
	}

	return nf, cancel, chans, nil
}

func (m *DesyncManager) handleReorder(nf *nfq.Nfqueue, a nfq.Attribute) {
	if a.PacketID == nil {
		return
	}
	id := *a.PacketID
	if a.Payload == nil {
		_ = nf.SetVerdict(id, nfq.NfAccept)
		return
	}

	bufPtr := m.reorderBufPool.Get().(*[]byte)
	defer m.reorderBufPool.Put(bufPtr)

	altered, changed, err := BuildReorderPacketInto(*a.Payload, *bufPtr)
	if err != nil {
		logrus.Debugf("[Desync] BuildReorderPacket error: %v", err)
		_ = nf.SetVerdict(id, nfq.NfAccept)
		return
	}
	if !changed {
		_ = nf.SetVerdict(id, nfq.NfAccept)
		return
	}

	if err := nf.SetVerdictWithOption(id, nfq.NfAccept, nfq.WithAlteredPacket(altered)); err != nil {
		_ = nf.SetVerdict(id, nfq.NfAccept)
		logrus.Debugf("[Desync] SetVerdictWithOption failed: %v", err)
		return
	}
	m.reorderCount.Add(1)
}

func (m *DesyncManager) handleInject(nf *nfq.Nfqueue, a nfq.Attribute) {
	if a.PacketID != nil {
		defer nf.SetVerdict(*a.PacketID, nfq.NfAccept)
	}
	if a.Payload == nil {
		return
	}

	bufPtr := m.injectBufPool.Get().(*[]byte)
	defer m.injectBufPool.Put(bufPtr)

	pkt, dstIP, isIPv6, ok := BuildInjectPacketInto(*a.Payload, uint8(m.cfg.DesyncInjectTTL), m.randomData[:], *bufPtr)
	if !ok {
		return
	}

	if isIPv6 {
		if m.rawFD6 < 0 || len(dstIP) != 16 {
			return
		}
		var sa syscall.SockaddrInet6
		copy(sa.Addr[:], dstIP)
		if err := syscall.Sendto(m.rawFD6, pkt, 0, &sa); err != nil {
			logrus.Debugf("[Desync] IPv6 inject sendto failed: %v", err)
			return
		}
	} else {
		if m.rawFD4 < 0 || len(dstIP) != 4 {
			return
		}
		var sa syscall.SockaddrInet4
		copy(sa.Addr[:], dstIP)
		if err := syscall.Sendto(m.rawFD4, pkt, 0, &sa); err != nil {
			logrus.Debugf("[Desync] IPv4 inject sendto failed: %v", err)
			return
		}
	}
	m.injectCount.Add(1)
}

func (m *DesyncManager) Status() string {
	if m == nil || (!m.cfg.DesyncReorder && !m.cfg.DesyncInject) {
		return "disabled"
	}
	var parts []string
	if m.cfg.DesyncReorder {
		parts = append(parts, fmt.Sprintf("Reorder=%d", m.reorderCount.Load()))
	}
	if m.cfg.DesyncInject {
		parts = append(parts, fmt.Sprintf("Inject(TTL=%d)=%d", m.cfg.DesyncInjectTTL, m.injectCount.Load()))
	}
	return "active (" + strings.Join(parts, ", ") + ")"
}

func (m *DesyncManager) Close() error {
	if m == nil {
		return nil
	}
	if m.reorderCancel != nil {
		m.reorderCancel()
	}
	if m.injectCancel != nil {
		m.injectCancel()
	}
	for _, ch := range m.reorderChans {
		if ch != nil {
			close(ch)
		}
	}
	for _, ch := range m.injectChans {
		if ch != nil {
			close(ch)
		}
	}
	m.wg.Wait()

	if m.reorderNf != nil {
		_ = m.reorderNf.Close()
	}
	if m.injectNf != nil {
		_ = m.injectNf.Close()
	}
	if m.rawFD4 >= 0 {
		_ = syscall.Close(m.rawFD4)
		m.rawFD4 = -1
	}
	if m.rawFD6 >= 0 {
		_ = syscall.Close(m.rawFD6)
		m.rawFD6 = -1
	}
	return nil
}
