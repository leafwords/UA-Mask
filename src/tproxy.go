//go:build linux
// +build linux

package main

import (
	"fmt"
	"net"
	"unsafe"

	"github.com/sirupsen/logrus"
	"golang.org/x/sys/unix"
)

const (
	soOriginalDst     = 80 // SO_ORIGINAL_DST (SOL_IP)
	ip6tSoOriginalDst = 80 // IP6T_SO_ORIGINAL_DST (SOL_IPV6)
)

// getOriginalDst recovers the pre-REDIRECT destination address for both IPv4 and IPv6 TCP connections
// using SyscallConn.Control so the socket's O_NONBLOCK flag is preserved for Go's epoll netpoller.
func getOriginalDst(conn *net.TCPConn) (*net.TCPAddr, error) {
	rawConn, err := conn.SyscallConn()
	if err != nil {
		return nil, fmt.Errorf("failed to get raw syscall conn: %w", err)
	}

	isIPv6 := false
	if raddr, ok := conn.RemoteAddr().(*net.TCPAddr); ok && raddr != nil && raddr.IP != nil {
		if raddr.IP.To4() == nil {
			isIPv6 = true
		}
	}

	var (
		resAddr *net.TCPAddr
		sockErr error
	)

	ctrlErr := rawConn.Control(func(fd uintptr) {
		if isIPv6 {
			var addr6 unix.RawSockaddrInet6
			addr6Len := uint32(unsafe.Sizeof(addr6))
			_, _, errno := unix.Syscall6(
				unix.SYS_GETSOCKOPT,
				fd,
				uintptr(unix.SOL_IPV6),
				uintptr(ip6tSoOriginalDst),
				uintptr(unsafe.Pointer(&addr6)),
				uintptr(unsafe.Pointer(&addr6Len)),
				0,
			)
			if errno != 0 {
				sockErr = fmt.Errorf("getsockopt IP6T_SO_ORIGINAL_DST failed: %v", errno)
				return
			}
			ip := make(net.IP, net.IPv6len)
			copy(ip, addr6.Addr[:])
			port := int(addr6.Port>>8 | addr6.Port<<8)
			resAddr = &net.TCPAddr{
				IP:   ip,
				Port: port,
			}
			return
		}

		var addr unix.RawSockaddrInet4
		addrLen := uint32(unsafe.Sizeof(addr))
		_, _, errno := unix.Syscall6(
			unix.SYS_GETSOCKOPT,
			fd,
			uintptr(unix.SOL_IP),
			uintptr(soOriginalDst),
			uintptr(unsafe.Pointer(&addr)),
			uintptr(unsafe.Pointer(&addrLen)),
			0,
		)
		if errno != 0 {
			sockErr = fmt.Errorf("getsockopt SO_ORIGINAL_DST failed: %v", errno)
			return
		}
		ip := net.IPv4(addr.Addr[0], addr.Addr[1], addr.Addr[2], addr.Addr[3])
		port := int(addr.Port>>8 | addr.Port<<8)
		resAddr = &net.TCPAddr{
			IP:   ip,
			Port: port,
		}
	})
	if ctrlErr != nil {
		return nil, fmt.Errorf("raw syscall control failed: %w", ctrlErr)
	}
	if sockErr != nil {
		return nil, sockErr
	}

	if isIPv6 {
		logrus.Debugf("[Tproxy] IPv6 original dst: [%s]:%d", resAddr.IP.String(), resAddr.Port)
	} else {
		logrus.Debugf("[Tproxy] IPv4 original dst: %s:%d", resAddr.IP.String(), resAddr.Port)
	}
	return resAddr, nil
}
