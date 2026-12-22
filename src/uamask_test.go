package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
	"unsafe"

	lru "github.com/hashicorp/golang-lru/v2"
	"github.com/sirupsen/logrus"
	"golang.org/x/sys/unix"
)

func TestSubmitToPoolFullRejectsInsteadOfBlocking(t *testing.T) {
	connChan := make(chan *net.TCPConn, 2)
	ln, err := net.ListenTCP("tcp", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	dialOne := func() (*net.TCPConn, net.Conn) {
		c, err := net.Dial("tcp", ln.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		s, err := ln.AcceptTCP()
		if err != nil {
			t.Fatal(err)
		}
		return s, c
	}

	s1, c1 := dialOne()
	defer c1.Close()
	defer s1.Close()
	s2, c2 := dialOne()
	defer c2.Close()
	defer s2.Close()
	s3, c3 := dialOne()
	defer c3.Close()

	ctx := context.Background()
	if !submitToPool(ctx, connChan, s1) {
		t.Fatal("first submit returned false")
	}
	if !submitToPool(ctx, connChan, s2) {
		t.Fatal("second submit returned false")
	}

	done := make(chan bool, 1)
	go func() {
		done <- submitToPool(ctx, connChan, s3)
	}()

	select {
	case keepGoing := <-done:
		if !keepGoing {
			t.Fatal("pool-full rejection should keep accept loop running")
		}
	case <-time.After(1 * time.Second):
		t.Fatal("submitToPool blocked when worker pool was full")
	}

	if len(connChan) != 2 {
		t.Fatalf("expected pool channel len 2, got %d", len(connChan))
	}

	_ = c3.SetReadDeadline(time.Now().Add(500 * time.Millisecond))
	buf := make([]byte, 1)
	_, err = c3.Read(buf)
	if err != io.EOF {
		t.Fatalf("expected rejected client conn EOF, got %v", err)
	}
}

func TestClampIdleTickStrictlyUnderHalfTimeout(t *testing.T) {
	timeouts := []time.Duration{
		4 * time.Nanosecond,
		10 * time.Nanosecond,
		40 * time.Millisecond,
		80 * time.Millisecond,
		150 * time.Millisecond,
		2 * time.Second,
		3 * time.Second,
		90 * time.Second,
		5 * time.Minute,
	}
	for _, to := range timeouts {
		tick := clampIdleTick(to, 0)
		if tick <= 0 || tick >= to/2 {
			t.Fatalf("timeout=%s produced bad tick=%s", to, tick)
		}
		explicit := clampIdleTick(to, to)
		if explicit <= 0 || explicit >= to/2 {
			t.Fatalf("explicit clamp timeout=%s produced bad tick=%s", to, explicit)
		}
	}
}

func TestIdleConnTimeoutAndActiveRenewal(t *testing.T) {
	c1, c2 := net.Pipe()
	defer c1.Close()
	defer c2.Close()
	if got := wrapIdleConn(c1, 0); got != c1 {
		t.Fatal("timeout=0 should return raw net.Conn")
	}

	a1, a2 := net.Pipe()
	defer a2.Close()
	wrapped := wrapIdleConn(a1, 80*time.Millisecond)
	defer wrapped.Close()

	buf := make([]byte, 8)
	_, err := wrapped.Read(buf)
	if err == nil {
		t.Fatal("expected idle read error after timeout")
	}

	b1, b2 := net.Pipe()
	defer b2.Close()
	w2 := wrapIdleConn(b1, 80*time.Millisecond)
	defer w2.Close()

	var stopped atomic.Bool
	go func() {
		tmp := make([]byte, 4)
		for !stopped.Load() {
			_, _ = b2.Read(tmp)
		}
	}()
	for i := 0; i < 6; i++ {
		time.Sleep(25 * time.Millisecond)
		if _, err := w2.Write([]byte("ping")); err != nil {
			t.Fatalf("active connection cut prematurely at iter %d: %v", i, err)
		}
	}
	stopped.Store(true)
}

func TestSniffHTTPBoundariesAndShortPayloads(t *testing.T) {
	h := &HTTPHandler{}

	cases := []struct {
		name  string
		input string
		want  bool
	}{
		{"standard GET", "GET /index.html HTTP/1.1\r\n", true},
		{"leading CRLF GET", "\r\nGET / HTTP/1.1\r\n", true},
		{"double leading CRLF POST", "\r\n\r\nPOST /api HTTP/1.1\r\n", true},
		{"too many leading CRLFs", "\r\n\r\n\r\nGET / HTTP/1.1\r\n", false},
		{"WebDAV PROPFIND", "PROPFIND /dav HTTP/1.1\r\n", true},
		{"WebDAV MKCOL", "MKCOL /dir HTTP/1.1\r\n", true},
		{"binary GET no space", "GET\x00\x01\x02\x03\x04", false},
		{"TLS ClientHello", "\x16\x03\x01\x00\x2a", false},
		{"short binary 2 bytes", "\x16\x03", false},
		{"short uppercase mismatch", "XY", false},
	}

	for _, tc := range cases {
		r := bufio.NewReader(strings.NewReader(tc.input))
		got, err := h.sniffHTTP(r)
		if err != nil {
			t.Fatalf("%s: unexpected err %v", tc.name, err)
		}
		if got != tc.want {
			t.Fatalf("%s: got %v, want %v", tc.name, got, tc.want)
		}
	}

	// Verify short single-byte non-HTTP payload does not block waiting for 7 bytes
	p1, p2 := net.Pipe()
	defer p1.Close()
	defer p2.Close()
	go func() {
		_, _ = p2.Write([]byte{0x16}) // 1 byte only, keep pipe open
	}()

	resCh := make(chan bool, 1)
	go func() {
		r := bufio.NewReader(p1)
		ok, err := h.sniffHTTP(r)
		if err != nil {
			t.Errorf("short non-HTTP peek returned error: %v", err)
		}
		resCh <- ok
	}()

	select {
	case ok := <-resCh:
		if ok {
			t.Fatal("1-byte TLS payload must not match HTTP")
		}
	case <-time.After(500 * time.Millisecond):
		t.Fatal("sniffHTTP blocked waiting for more bytes on 1-byte binary payload")
	}
}

func TestUpgradeConnectionDoesNotReportNonHttp(t *testing.T) {
	cache, _ := lru.New[string, string](64)
	cfg := &Config{
		UserAgent:                  "FFF",
		BufferSize:                 4096,
		KeywordsList:               []string{"Android"},
		EnableFirewallUABypass:     true,
		FirewallNonHttpThreshold:   1,
		FirewallHttpCooldownPeriod: time.Minute,
		FirewallDecisionDelay:      10 * time.Millisecond,
		FirewallIPSetName:          "UAmask_bypass_set",
		FirewallType:               "nft",
		FirewallTimeout:            60,
	}
	stats := NewStats()
	fwMgr := NewFirewallSetManager(logrus.New(), 16, cfg)
	h := NewHTTPHandler(cfg, stats, cache, fwMgr)

	clientSrc, clientApp := net.Pipe()
	serverDst, serverApp := net.Pipe()
	defer clientApp.Close()
	defer serverApp.Close()

	done := make(chan struct{})
	go func() {
		h.ModifyAndForward(serverDst, clientSrc, "93.184.216.34:9000", "93.184.216.34", 9000)
		serverDst.Close()
		close(done)
	}()

	// Drain serverDst
	received := make(chan string, 1)
	go func() {
		b, _ := io.ReadAll(serverApp)
		received <- string(b)
	}()

	req := "GET /ws HTTP/1.1\r\nHost: example.com\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nUser-Agent: Dalvik/Android\r\n\r\nBINARY_WS_FRAME"
	_, _ = clientApp.Write([]byte(req))
	clientApp.Close()

	<-done
	out := <-received
	if !strings.Contains(out, "User-Agent: FFF") || !strings.Contains(out, "BINARY_WS_FRAME") {
		t.Fatalf("unexpected tunnel output: %q", out)
	}
	if len(fwMgr.nonHttpEventChan) != 0 {
		t.Fatalf("upgraded HTTP->WebSocket connection polluted nonHttpEventChan")
	}
}

func TestIPv6OffloadAndProtectedHTTPPorts(t *testing.T) {
	for _, p := range []int{80, 8080, 8081} {
		if !isProtectedHTTPPort(p) {
			t.Fatalf("port %d must be protected", p)
		}
	}

	// EnableIPv6 = false ignores IPv6 offload
	cfgOff := &Config{EnableIPv6: false, FirewallIPSetName: "UAmask_bypass_set", FirewallType: "nft", FirewallTimeout: 60}
	mOff := NewFirewallSetManager(logrus.New(), 16, cfgOff)
	mOff.ReportNonHttpEvent("2409:8a55::1", 9000)
	mOff.Add("2409:8a55::1", 9000, "UAmask_bypass_set", "nft", 60)
	if len(mOff.nonHttpEventChan) != 0 || len(mOff.queue) != 0 {
		t.Fatal("IPv6 events should be ignored when EnableIPv6=false")
	}

	// EnableIPv6 = true accepts non-HTTP IPv6 port -> UAmask_bypass_set6, rejects 80/8080/8081
	cfgOn := &Config{EnableIPv6: true, FirewallIPSetName: "UAmask_bypass_set", FirewallType: "nft", FirewallTimeout: 60}
	mOn := NewFirewallSetManager(logrus.New(), 16, cfgOn)
	mOn.Add("2409:8a55::1", 80, "UAmask_bypass_set", "nft", 60)
	if len(mOn.queue) != 0 {
		t.Fatal("port 80 IPv6 must not be queued for bypass")
	}
	mOn.Add("2409:8a55::1", 9000, "UAmask_bypass_set", "nft", 60)
	if len(mOn.queue) != 1 {
		t.Fatalf("expected 1 queued IPv6 offload item, got %d", len(mOn.queue))
	}
	item := <-mOn.queue
	if !item.isIPv6 || item.setName != "UAmask_bypass_set6" {
		t.Fatalf("unexpected IPv6 item routing: %+v", item)
	}
}

func TestLoadTcSpecHasIPv6AndAllPrograms(t *testing.T) {
	spec, err := loadTc()
	if err != nil {
		t.Fatalf("loadTc failed: %v", err)
	}
	if _, ok := spec.Variables["target_ttl"]; !ok {
		t.Fatal("missing target_ttl variable in tc_bpfel.o")
	}
	if _, ok := spec.Variables["enable_ipv6"]; !ok {
		t.Fatal("missing enable_ipv6 variable in tc_bpfel.o")
	}
	for _, progName := range []string{"set_ip_ttl", "set_ip_id_zero", "clear_tcp_syn_ts", "set_tcp_syn_window", "block_quic"} {
		if _, ok := spec.Programs[progName]; !ok {
			t.Fatalf("missing eBPF program %q in tc_bpfel.o", progName)
		}
	}
}

func TestShouldSkipL3Iface(t *testing.T) {
	for _, name := range []string{"", "lo", "br-lan", "tailscale0", "wg0", "tun0", "ifb4wan", "nikki", "mihomo0", "utun1", "clash0"} {
		if !shouldSkipL3Iface(name) {
			t.Fatalf("expected interface %q to be skipped", name)
		}
	}
	for _, name := range []string{"wan", "wan2", "wan6", "vwan1", "pppoe-wan", "pppoe-wan2", "br-wan"} {
		if shouldSkipL3Iface(name) {
			t.Fatalf("expected interface %q to be eligible", name)
		}
	}
}

func TestReadL3IfacesFromFile(t *testing.T) {
	if got := readL3IfacesFromFile(""); got != "" {
		t.Fatalf("expected empty string for empty path, got %q", got)
	}
	dir := t.TempDir()
	missing := filepath.Join(dir, "missing")
	if got := readL3IfacesFromFile(missing); got != "" {
		t.Fatalf("expected empty string for missing file, got %q", got)
	}
	p := filepath.Join(dir, "l3_ifaces")
	if err := os.WriteFile(p, []byte("  wan,pppoe-wan1, pppoe-wan2 \n"), 0644); err != nil {
		t.Fatal(err)
	}
	got := readL3IfacesFromFile(p)
	if got != "wan,pppoe-wan1, pppoe-wan2" {
		t.Fatalf("unexpected file content: %q", got)
	}
	parsed := parseIfaceList(got)
	want := []string{"wan", "pppoe-wan1", "pppoe-wan2"}
	if len(parsed) != len(want) {
		t.Fatalf("parsed=%v want=%v", parsed, want)
	}
	for i := range want {
		if parsed[i] != want[i] {
			t.Fatalf("parsed[%d]=%q want=%q", i, parsed[i], want[i])
		}
	}
}

func TestDesyncInjectMarkOrthogonal(t *testing.T) {
	const mwan3Mask = 0x00003f00
	const nikkiMask = 0x000000ff
	if DesyncInjectMark&mwan3Mask != 0 {
		t.Fatalf("DesyncInjectMark 0x%x overlaps mwan3 mask 0x%x", DesyncInjectMark, mwan3Mask)
	}
	if DesyncInjectMark&nikkiMask != 0 {
		t.Fatalf("DesyncInjectMark 0x%x overlaps nikki mask 0x%x", DesyncInjectMark, nikkiMask)
	}
	if (DesyncInjectMark & DesyncInjectMask) != DesyncInjectMark {
		t.Fatalf("DesyncInjectMark 0x%x not covered by mask 0x%x", DesyncInjectMark, DesyncInjectMask)
	}
	if uint32(DesyncInjectMark) > 0x7fffffff {
		t.Fatalf("DesyncInjectMark 0x%x exceeds positive int32 range", DesyncInjectMark)
	}
}

func TestBuildPktInfoCmsg(t *testing.T) {
	if c := buildPktInfo4Cmsg(0); c != nil {
		t.Fatal("expected nil cmsg for ifindex=0")
	}
	c4 := buildPktInfo4Cmsg(7)
	h4 := (*unix.Cmsghdr)(unsafe.Pointer(&c4[0]))
	if h4.Level != unix.IPPROTO_IP || h4.Type != unix.IP_PKTINFO {
		t.Fatalf("unexpected IPv4 cmsg hdr: %+v", h4)
	}
	pi4 := (*unix.Inet4Pktinfo)(unsafe.Pointer(&c4[unix.CmsgLen(0)]))
	if pi4.Ifindex != 7 {
		t.Fatalf("expected IPv4 ifindex 7, got %d", pi4.Ifindex)
	}

	c6 := buildPktInfo6Cmsg(11)
	h6 := (*unix.Cmsghdr)(unsafe.Pointer(&c6[0]))
	if h6.Level != unix.IPPROTO_IPV6 || h6.Type != unix.IPV6_PKTINFO {
		t.Fatalf("unexpected IPv6 cmsg hdr: %+v", h6)
	}
	pi6 := (*unix.Inet6Pktinfo)(unsafe.Pointer(&c6[unix.CmsgLen(0)]))
	if pi6.Ifindex != 11 {
		t.Fatalf("expected IPv6 ifindex 11, got %d", pi6.Ifindex)
	}
}

func makeTestTCPPacket(isIPv6 bool, srcIP, dstIP net.IP, srcPort, dstPort uint16, seq, ack uint32, ttl, flags uint8, payload []byte) []byte {
	ipLen := 20
	if isIPv6 {
		ipLen = 40
	}
	raw := make([]byte, ipLen+20+len(payload))
	if isIPv6 {
		raw[0] = 0x60
		binary.BigEndian.PutUint16(raw[4:6], uint16(20+len(payload)))
		raw[6] = 6
		raw[7] = ttl
		copy(raw[8:24], srcIP.To16())
		copy(raw[24:40], dstIP.To16())
	} else {
		raw[0] = 0x45
		binary.BigEndian.PutUint16(raw[2:4], uint16(len(raw)))
		raw[8] = ttl
		raw[9] = 6
		copy(raw[12:16], srcIP.To4())
		copy(raw[16:20], dstIP.To4())
		binary.BigEndian.PutUint16(raw[10:12], ipv4HeaderChecksum(raw[:20]))
	}
	tcp := raw[ipLen:]
	binary.BigEndian.PutUint16(tcp[0:2], srcPort)
	binary.BigEndian.PutUint16(tcp[2:4], dstPort)
	binary.BigEndian.PutUint32(tcp[4:8], seq)
	binary.BigEndian.PutUint32(tcp[8:12], ack)
	tcp[12] = 5 << 4
	tcp[13] = flags
	binary.BigEndian.PutUint16(tcp[14:16], 65535)
	copy(tcp[20:], payload)
	binary.BigEndian.PutUint16(tcp[16:18], tcpChecksum(isIPv6, raw[:ipLen], tcp))
	return raw
}

func TestCheckInjectTTL(t *testing.T) {
	if CheckInjectTTL(54, 3) != true { // dis = 10 > 3
		t.Fatal("expected CheckInjectTTL(54, 3) == true")
	}
	if CheckInjectTTL(62, 3) != false { // dis = 2 < 3
		t.Fatal("expected CheckInjectTTL(62, 3) == false")
	}
	if CheckInjectTTL(61, 3) != false { // dis = 3 == 3 (not strictly smaller)
		t.Fatal("expected CheckInjectTTL(61, 3) == false")
	}
	if CheckInjectTTL(115, 5) != true { // dis = 13 > 5
		t.Fatal("expected CheckInjectTTL(115, 5) == true")
	}
}

func TestBuildReorderPacketIPv4AndIPv6(t *testing.T) {
	payload := []byte("GET / HTTP/1.1\r\nHost: example.com\r\n\r\n")
	raw4 := makeTestTCPPacket(false, net.IPv4(10, 0, 0, 2), net.IPv4(93, 184, 216, 34), 40000, 80, 1000, 2000, 64, desyncTCPFlagPSH|desyncTCPFlagACK, payload)
	alt4, changed4, err := BuildReorderPacket(raw4)
	if err != nil || !changed4 {
		t.Fatalf("IPv4 BuildReorderPacket failed: changed=%v err=%v", changed4, err)
	}
	split := len(payload) / 2
	if int(binary.BigEndian.Uint16(alt4[2:4])) != 40+len(payload[split:]) {
		t.Fatalf("unexpected IPv4 length: %d", binary.BigEndian.Uint16(alt4[2:4]))
	}
	if binary.BigEndian.Uint32(alt4[24:28]) != 1000+uint32(split) {
		t.Fatalf("unexpected IPv4 TCP seq: %d", binary.BigEndian.Uint32(alt4[24:28]))
	}
	if !bytes.Equal(alt4[40:], payload[split:]) {
		t.Fatalf("unexpected IPv4 second fragment: %q", string(alt4[40:]))
	}
	// Verify valid IPv4 & TCP checksums after BuildReorderPacket
	ipHdrCopy := append([]byte(nil), alt4[:20]...)
	if got := binary.BigEndian.Uint16(alt4[10:12]); got != ipv4HeaderChecksum(ipHdrCopy) {
		t.Fatalf("bad IPv4 checksum %x", got)
	}
	tcpCopy := append([]byte(nil), alt4[20:]...)
	if got := binary.BigEndian.Uint16(alt4[36:38]); got != tcpChecksum(false, alt4[:20], tcpCopy) {
		t.Fatalf("bad IPv4 TCP checksum %x", got)
	}

	// IPv6
	raw6 := makeTestTCPPacket(true, net.ParseIP("2409:8a55::1"), net.ParseIP("2400:da00::6666"), 40001, 443, 5000, 6000, 64, desyncTCPFlagPSH|desyncTCPFlagACK, payload)
	alt6, changed6, err := BuildReorderPacket(raw6)
	if err != nil || !changed6 {
		t.Fatalf("IPv6 BuildReorderPacket failed: changed=%v err=%v", changed6, err)
	}
	if int(binary.BigEndian.Uint16(alt6[4:6])) != 20+len(payload[split:]) {
		t.Fatalf("unexpected IPv6 payload len: %d", binary.BigEndian.Uint16(alt6[4:6]))
	}
	if binary.BigEndian.Uint32(alt6[44:48]) != 5000+uint32(split) {
		t.Fatalf("unexpected IPv6 TCP seq: %d", binary.BigEndian.Uint32(alt6[44:48]))
	}
	tcp6Copy := append([]byte(nil), alt6[40:]...)
	if got := binary.BigEndian.Uint16(alt6[56:58]); got != tcpChecksum(true, alt6[:40], tcp6Copy) {
		t.Fatalf("bad IPv6 TCP checksum %x", got)
	}

	// 1-byte payload & FIN must pass untouched
	tiny := makeTestTCPPacket(false, net.IPv4(10, 0, 0, 2), net.IPv4(93, 184, 216, 34), 40000, 80, 1, 1, 64, desyncTCPFlagACK, []byte("x"))
	if _, ch, err := BuildReorderPacket(tiny); err != nil || ch {
		t.Fatal("1-byte payload should not be modified")
	}
	fin := makeTestTCPPacket(false, net.IPv4(10, 0, 0, 2), net.IPv4(93, 184, 216, 34), 40000, 80, 1, 1, 64, desyncTCPFlagFIN|desyncTCPFlagACK, payload)
	if _, ch, err := BuildReorderPacket(fin); err != nil || ch {
		t.Fatal("FIN packet should not be modified")
	}
}

func TestBuildInjectPacketIPv4AndIPv6(t *testing.T) {
	randPay := bytes.Repeat([]byte("Z"), 64)

	// IPv4 SYN+ACK from server TTL=54 (dis=10 > injectTTL=3)
	synAck4 := makeTestTCPPacket(false, net.IPv4(93, 184, 216, 34), net.IPv4(10, 129, 178, 160), 80, 41234, 9000, 5001, 54, desyncTCPFlagSYN|desyncTCPFlagACK, nil)
	pkt4, dst4, isV6, ok := BuildInjectPacket(synAck4, 3, randPay)
	if !ok || isV6 || !net.IP(dst4).Equal(net.IPv4(93, 184, 216, 34)) {
		t.Fatalf("unexpected IPv4 BuildInjectPacket result: ok=%v isV6=%v dst=%v", ok, isV6, dst4)
	}
	if pkt4[8] != 3 {
		t.Fatalf("expected injected TTL 3, got %d", pkt4[8])
	}
	if binary.BigEndian.Uint16(pkt4[20:22]) != 41234 || binary.BigEndian.Uint16(pkt4[22:24]) != 80 {
		t.Fatal("ports were not swapped cleanly")
	}
	if binary.BigEndian.Uint32(pkt4[24:28]) != 5001 || binary.BigEndian.Uint32(pkt4[28:32]) != 9001 {
		t.Fatalf("unexpected seq/ack: %d / %d", binary.BigEndian.Uint32(pkt4[24:28]), binary.BigEndian.Uint32(pkt4[28:32]))
	}
	if pkt4[33] != (desyncTCPFlagPSH | desyncTCPFlagACK) {
		t.Fatalf("expected PSH|ACK, got %x", pkt4[33])
	}
	tcpCopy := append([]byte(nil), pkt4[20:]...)
	if got := binary.BigEndian.Uint16(pkt4[36:38]); got != tcpChecksum(false, pkt4[:20], tcpCopy) {
		t.Fatalf("bad injected IPv4 TCP checksum %x", got)
	}

	// IPv6 SYN+ACK from server HopLimit=52 (dis=12 > injectTTL=3)
	synAck6 := makeTestTCPPacket(true, net.ParseIP("2400:da00::6666"), net.ParseIP("2409:8a55::10"), 443, 51234, 7000, 8001, 52, desyncTCPFlagSYN|desyncTCPFlagACK, nil)
	pkt6, dst6, isV6, ok := BuildInjectPacket(synAck6, 3, randPay)
	if !ok || !isV6 || !net.IP(dst6).Equal(net.ParseIP("2400:da00::6666")) {
		t.Fatalf("unexpected IPv6 BuildInjectPacket result: ok=%v isV6=%v dst=%v", ok, isV6, net.IP(dst6))
	}
	if pkt6[7] != 3 {
		t.Fatalf("expected HopLimit 3, got %d", pkt6[7])
	}
	tcp6Copy := append([]byte(nil), pkt6[40:]...)
	if got := binary.BigEndian.Uint16(pkt6[56:58]); got != tcpChecksum(true, pkt6[:40], tcp6Copy) {
		t.Fatalf("bad injected IPv6 TCP checksum %x", got)
	}

	// TTL distance too close -> skipped
	tooClose := makeTestTCPPacket(false, net.IPv4(10, 129, 1, 1), net.IPv4(10, 129, 178, 160), 80, 41234, 1, 2, 62, desyncTCPFlagSYN|desyncTCPFlagACK, nil)
	if _, _, _, ok := BuildInjectPacket(tooClose, 3, randPay); ok {
		t.Fatal("expected nearby server (TTL=62, dis=2) to be skipped")
	}
}

func TestForwardStreamTCPSpliceAndIdleTimeout(t *testing.T) {
	ln, err := net.ListenTCP("tcp", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	dialPair := func() (*net.TCPConn, *net.TCPConn) {
		c, err := net.DialTCP("tcp", nil, ln.Addr().(*net.TCPAddr))
		if err != nil {
			t.Fatal(err)
		}
		s, err := ln.AcceptTCP()
		if err != nil {
			t.Fatal(err)
		}
		return c, s
	}

	// Verify splice transfer over real *net.TCPConn wrapped in idleConn
	srcC, srcS := dialPair()
	defer srcC.Close()
	defer srcS.Close()
	dstC, dstS := dialPair()
	defer dstC.Close()
	defer dstS.Close()

	payload := bytes.Repeat([]byte("A"), 64*1024+123)
	var lastAct atomic.Int64
	lastAct.Store(time.Now().UnixNano())

	doneFwd := make(chan struct{})
	go func() {
		defer close(doneFwd)
		_, _ = forwardStream(wrapIdleConn(dstC, 500*time.Millisecond), wrapIdleConn(srcS, 500*time.Millisecond), 500*time.Millisecond, &lastAct, nil)
		_ = dstC.CloseWrite()
	}()

	go func() {
		_, _ = srcC.Write(payload)
		_ = srcC.CloseWrite()
	}()

	got, err := io.ReadAll(dstS)
	if err != nil {
		t.Fatalf("dst read failed: %v", err)
	}
	<-doneFwd
	if !bytes.Equal(got, payload) {
		t.Fatalf("forwarded payload mismatch: got %d bytes, want %d", len(got), len(payload))
	}

	// Verify idle timeout fires when no data flows
	iSrcC, iSrcS := dialPair()
	defer iSrcC.Close()
	defer iSrcS.Close()
	iDstC, iDstS := dialPair()
	defer iDstC.Close()
	defer iDstS.Close()

	var idleAct atomic.Int64
	idleAct.Store(time.Now().UnixNano())
	errCh := make(chan error, 1)
	go func() {
		_, err := forwardStream(iDstC, iSrcS, 80*time.Millisecond, &idleAct, nil)
		errCh <- err
	}()
	select {
	case err := <-errCh:
		if err == nil {
			t.Fatal("expected timeout error from idle forwardStream")
		}
	case <-time.After(1 * time.Second):
		t.Fatal("idle forwardStream did not time out")
	}
}

func TestForwardStreamPoolFallbackAndFastBinaryPrefix(t *testing.T) {
	if !isFastNonHTTPPrefix([]byte{0x16, 0x03, 0x01, 0x00, 0x20}) {
		t.Fatal("expected TLS ClientHello to trigger fast bypass")
	}
	if !isFastNonHTTPPrefix([]byte("\x13BitTorrent protocol")) {
		t.Fatal("expected BitTorrent handshake to trigger fast bypass")
	}
	if !isFastNonHTTPPrefix([]byte("SSH-2.0-OpenSSH_9.0\r\n")) {
		t.Fatal("expected SSH banner to trigger fast bypass")
	}
	if isFastNonHTTPPrefix([]byte("GET / HTTP/1.1\r\n")) {
		t.Fatal("HTTP GET must not trigger fast bypass")
	}

	pool := &sync.Pool{
		New: func() any {
			b := make([]byte, 1024)
			return &b
		},
	}
	p1, p2 := net.Pipe()
	p3, p4 := net.Pipe()
	defer p1.Close()
	defer p2.Close()
	defer p3.Close()
	defer p4.Close()

	var lastAct atomic.Int64
	lastAct.Store(time.Now().UnixNano())
	go func() {
		_, _ = p1.Write([]byte("hello-fallback"))
		_ = p1.Close()
	}()
	go func() {
		_, _ = forwardStream(p3, p2, 500*time.Millisecond, &lastAct, pool)
		_ = p3.Close()
	}()
	out, err := io.ReadAll(p4)
	if err != nil {
		t.Fatalf("fallback forwardStream read err: %v", err)
	}
	if string(out) != "hello-fallback" {
		t.Fatalf("unexpected fallback output: %q", string(out))
	}
}

func TestPortProfilesBoundedAndFastBypassAndHTTPPoolQuota(t *testing.T) {
	cfg := &Config{
		FirewallIPSetName:          "UAmask_bypass_set",
		FirewallType:               "nft",
		FirewallTimeout:            3600,
		FirewallNonHttpThreshold:   2,
		FirewallDecisionDelay:      5 * time.Second,
		FirewallHttpCooldownPeriod: time.Minute,
	}
	m := NewFirewallSetManager(logrus.New(), 64, cfg)
	for i := 0; i < maxPortProfiles+250; i++ {
		ip := fmt.Sprintf("1.2.%d.%d", (i>>8)&0xff, i&0xff)
		m.handleNonHttpEvent(ip, 20000+i%1000)
	}
	if len(m.portProfiles) > maxPortProfiles {
		t.Fatalf("portProfiles exceeded cap %d: got %d", maxPortProfiles, len(m.portProfiles))
	}

	m.ReportFastNonHttpEvent("8.8.8.8", 80)
	if len(m.queue) != 0 {
		t.Fatal("protected port 80 must never be fast-bypassed")
	}
	m.ReportFastNonHttpEvent("8.8.8.8", 51413)
	if len(m.queue) != 1 {
		t.Fatalf("expected non-HTTP port to fast-queue immediately, got len=%d", len(m.queue))
	}

	// Verify reserved HTTP worker quota prevents P2P flood from starving port 80
	httpWorkers, otherWorkers := splitPoolSizes(200)
	if httpWorkers != 50 || otherWorkers != 150 {
		t.Fatalf("unexpected pool split: http=%d other=%d", httpWorkers, otherWorkers)
	}
	ln, err := net.ListenTCP("tcp", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	dialOne := func() (*net.TCPConn, net.Conn) {
		c, _ := net.Dial("tcp", ln.Addr().String())
		s, _ := ln.AcceptTCP()
		return s, c
	}
	httpCh := make(chan connJob, 1)
	otherCh := make(chan connJob, 1)
	s1, c1 := dialOne()
	defer c1.Close()
	defer s1.Close()
	s2, c2 := dialOne()
	defer c2.Close()
	s3, c3 := dialOne()
	defer c3.Close()
	defer s3.Close()

	// Fill general pool completely with P2P port
	submitJobToPool(context.Background(), httpCh, otherCh, connJob{conn: s1, origDst: &net.TCPAddr{Port: 51413}})
	// Second P2P must be rejected without touching httpCh
	submitJobToPool(context.Background(), httpCh, otherCh, connJob{conn: s2, origDst: &net.TCPAddr{Port: 51414}})
	if len(httpCh) != 0 || len(otherCh) != 1 {
		t.Fatalf("P2P should not enter httpCh: http=%d other=%d", len(httpCh), len(otherCh))
	}
	// Port 80 still gets admitted into httpCh!
	submitJobToPool(context.Background(), httpCh, otherCh, connJob{conn: s3, origDst: &net.TCPAddr{Port: 80}})
	if len(httpCh) != 1 {
		t.Fatalf("expected HTTP port 80 to be admitted into reserved httpCh, len=%d", len(httpCh))
	}
}

func TestBuildPacketIntoMatchesAllocatingVariants(t *testing.T) {
	payload := []byte("GET /test HTTP/1.1\r\nHost: a.com\r\n\r\n")
	raw4 := makeTestTCPPacket(false, net.IPv4(10, 0, 0, 2), net.IPv4(93, 184, 216, 34), 40000, 80, 1000, 2000, 64, desyncTCPFlagPSH|desyncTCPFlagACK, payload)
	want, wantCh, wantErr := BuildReorderPacket(raw4)
	scratch := make([]byte, 0, 1600)
	got, gotCh, gotErr := BuildReorderPacketInto(raw4, scratch)
	if wantErr != nil || gotErr != nil || wantCh != gotCh || !bytes.Equal(want, got) {
		t.Fatalf("BuildReorderPacketInto mismatch: ch=%v/%v err=%v/%v eq=%v", wantCh, gotCh, wantErr, gotErr, bytes.Equal(want, got))
	}

	randPay := bytes.Repeat([]byte("Q"), 64)
	synAck4 := makeTestTCPPacket(false, net.IPv4(93, 184, 216, 34), net.IPv4(10, 129, 178, 160), 80, 41234, 9000, 5001, 54, desyncTCPFlagSYN|desyncTCPFlagACK, nil)
	wp, wd, w6, wok := BuildInjectPacket(synAck4, 3, randPay)
	injScratch := make([]byte, 0, 128)
	gp, gd, g6, gok := BuildInjectPacketInto(synAck4, 3, randPay, injScratch)
	if !wok || !gok || w6 != g6 || !bytes.Equal(wp, gp) || !bytes.Equal(wd, gd) {
		t.Fatalf("BuildInjectPacketInto mismatch: ok=%v/%v eqPkt=%v eqDst=%v", wok, gok, bytes.Equal(wp, gp), bytes.Equal(wd, gd))
	}
}
