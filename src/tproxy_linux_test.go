//go:build linux
// +build linux

package main

import (
	"net"
	"testing"

	"golang.org/x/sys/unix"
)

func checkNonBlocking(t *testing.T, conn *net.TCPConn, phase string) {
	t.Helper()
	raw, err := conn.SyscallConn()
	if err != nil {
		t.Fatalf("%s: SyscallConn failed: %v", phase, err)
	}
	var flags int
	var fcntlErr error
	if err := raw.Control(func(fd uintptr) {
		flags, fcntlErr = unix.FcntlInt(fd, unix.F_GETFL, 0)
	}); err != nil {
		t.Fatalf("%s: Control failed: %v", phase, err)
	}
	if fcntlErr != nil {
		t.Fatalf("%s: fcntl F_GETFL failed: %v", phase, fcntlErr)
	}
	if flags&unix.O_NONBLOCK == 0 {
		t.Fatalf("%s: socket lost O_NONBLOCK (flags=0x%x)", phase, flags)
	}
}

func TestGetOriginalDstPreservesNonBlocking(t *testing.T) {
	ln, err := net.ListenTCP("tcp", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	client, err := net.DialTCP("tcp", nil, ln.Addr().(*net.TCPAddr))
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()

	srv, err := ln.AcceptTCP()
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()

	checkNonBlocking(t, srv, "before getOriginalDst")
	_, _ = getOriginalDst(srv) // returns ENOENT on non-NAT loopback, still exercises SyscallConn().Control
	checkNonBlocking(t, srv, "after getOriginalDst")
}
