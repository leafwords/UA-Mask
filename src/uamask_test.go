package main

import (
	"bufio"
	"context"
	"io"
	"net"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	lru "github.com/hashicorp/golang-lru/v2"
	"github.com/sirupsen/logrus"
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
	for _, name := range []string{"", "lo", "br-lan", "tailscale0", "wg0", "tun0", "ifb4wan"} {
		if !shouldSkipL3Iface(name) {
			t.Fatalf("expected interface %q to be skipped", name)
		}
	}
	for _, name := range []string{"wan", "wan6", "pppoe-wan"} {
		if shouldSkipL3Iface(name) {
			t.Fatalf("expected interface %q to be eligible", name)
		}
	}
}
