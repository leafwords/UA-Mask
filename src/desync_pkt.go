package main

import (
	"encoding/binary"
	"fmt"
)

const (
	// High 16 bits keep Desync mark strictly orthogonal to mwan3 (0x3f00) and nikki/mihomo (0x00ff),
	// while remaining positive as a signed 32-bit int on mipsel_24kc.
	DesyncInjectMark   = 0x0c910000
	DesyncInjectMask   = 0xffff0000
	DesyncReorderQueue = 10901
	DesyncInjectQueue  = 10902

	desyncTCPFlagFIN = 0x01
	desyncTCPFlagSYN = 0x02
	desyncTCPFlagRST = 0x04
	desyncTCPFlagPSH = 0x08
	desyncTCPFlagACK = 0x10
)

type parsedL3L4 struct {
	isIPv6    bool
	ipHdrLen  int
	totalLen  int
	ttl       uint8
	tcpOff    int
	tcpHdrLen int
}

func parseL3L4(raw []byte) (parsedL3L4, bool) {
	if len(raw) < 20 {
		return parsedL3L4{}, false
	}
	ver := raw[0] >> 4
	var out parsedL3L4
	var proto uint8

	switch ver {
	case 4:
		ihl := int(raw[0]&0x0f) * 4
		if ihl < 20 || ihl > len(raw) {
			return parsedL3L4{}, false
		}
		totLen := int(binary.BigEndian.Uint16(raw[2:4]))
		if totLen < ihl || totLen > len(raw) {
			return parsedL3L4{}, false
		}
		if binary.BigEndian.Uint16(raw[6:8])&0x3FFF != 0 {
			return parsedL3L4{}, false
		}
		out.isIPv6 = false
		out.ipHdrLen = ihl
		out.totalLen = totLen
		out.ttl = raw[8]
		proto = raw[9]
	case 6:
		if len(raw) < 40 {
			return parsedL3L4{}, false
		}
		payLen := int(binary.BigEndian.Uint16(raw[4:6]))
		totLen := 40 + payLen
		if totLen > len(raw) {
			return parsedL3L4{}, false
		}
		out.isIPv6 = true
		out.ipHdrLen = 40
		out.totalLen = totLen
		out.ttl = raw[7]
		proto = raw[6]
	default:
		return parsedL3L4{}, false
	}

	if proto != 6 || out.totalLen < out.ipHdrLen+20 {
		return parsedL3L4{}, false
	}

	tcpOff := out.ipHdrLen
	tcpHdrLen := int(raw[tcpOff+12]>>4) * 4
	if tcpHdrLen < 20 || tcpOff+tcpHdrLen > out.totalLen {
		return parsedL3L4{}, false
	}
	out.tcpOff = tcpOff
	out.tcpHdrLen = tcpHdrLen
	return out, true
}

func onesCompSum(sum uint32, b []byte) uint32 {
	n := len(b)
	for i := 0; i+1 < n; i += 2 {
		sum += uint32(binary.BigEndian.Uint16(b[i : i+2]))
	}
	if n%2 == 1 {
		sum += uint32(b[n-1]) << 8
	}
	return sum
}

func finishChecksum(sum uint32) uint16 {
	for sum>>16 != 0 {
		sum = (sum & 0xffff) + (sum >> 16)
	}
	return ^uint16(sum)
}

func ipv4HeaderChecksum(hdr []byte) uint16 {
	if len(hdr) < 20 {
		return 0
	}
	hdr[10] = 0
	hdr[11] = 0
	return finishChecksum(onesCompSum(0, hdr))
}

func tcpChecksum(isIPv6 bool, ipHdr []byte, tcpSeg []byte) uint16 {
	if len(tcpSeg) < 20 {
		return 0
	}
	tcpSeg[16] = 0
	tcpSeg[17] = 0

	var sum uint32
	if isIPv6 {
		sum = onesCompSum(sum, ipHdr[8:24])  // src
		sum = onesCompSum(sum, ipHdr[24:40]) // dst
		var lenProto [8]byte
		binary.BigEndian.PutUint32(lenProto[0:4], uint32(len(tcpSeg)))
		lenProto[7] = 6 // IPPROTO_TCP
		sum = onesCompSum(sum, lenProto[:])
	} else {
		sum = onesCompSum(sum, ipHdr[12:16]) // src
		sum = onesCompSum(sum, ipHdr[16:20]) // dst
		var protoLen [4]byte
		protoLen[1] = 6 // IPPROTO_TCP
		binary.BigEndian.PutUint16(protoLen[2:4], uint16(len(tcpSeg)))
		sum = onesCompSum(sum, protoLen[:])
	}
	sum = onesCompSum(sum, tcpSeg)
	return finishChecksum(sum)
}

// CheckInjectTTL validates that injectTTL is strictly smaller than the estimated hop distance
// so the spoofed packet expires before reaching the remote server.
func CheckInjectTTL(pktTTL, injectTTL uint8) bool {
	if injectTTL == 0 {
		return false
	}
	var dis uint8
	switch {
	case pktTTL <= 64:
		dis = 64 - pktTTL
	case pktTTL <= 128:
		dis = 128 - pktTTL
	default:
		dis = 255 - pktTTL
	}
	return injectTTL < dis
}

// BuildReorderPacket splits a TCP packet's payload in half, drops the first fragment,
// advances TCP Seq by splitPoint, and returns the reserialized second fragment.
func BuildReorderPacket(raw []byte) ([]byte, bool, error) {
	return BuildReorderPacketInto(raw, nil)
}

// BuildReorderPacketInto writes the split second TCP fragment into dst (reusing capacity if large enough).
func BuildReorderPacketInto(raw []byte, dst []byte) ([]byte, bool, error) {
	p, ok := parseL3L4(raw)
	if !ok {
		return nil, false, nil
	}

	flags := raw[p.tcpOff+13]
	if flags&(desyncTCPFlagFIN|desyncTCPFlagSYN|desyncTCPFlagRST) != 0 {
		return nil, false, nil
	}

	payloadOff := p.tcpOff + p.tcpHdrLen
	payloadLen := p.totalLen - payloadOff
	if payloadLen <= 1 {
		return nil, false, nil
	}

	splitPoint := payloadLen / 2
	secondFrag := raw[payloadOff+splitPoint : p.totalLen]
	needLen := payloadOff + len(secondFrag)

	var out []byte
	if cap(dst) >= needLen {
		out = dst[:needLen]
	} else {
		out = make([]byte, needLen)
	}
	copy(out[:payloadOff], raw[:payloadOff])
	copy(out[payloadOff:], secondFrag)

	oldSeq := binary.BigEndian.Uint32(out[p.tcpOff+4 : p.tcpOff+8])
	binary.BigEndian.PutUint32(out[p.tcpOff+4:p.tcpOff+8], oldSeq+uint32(splitPoint))

	if p.isIPv6 {
		binary.BigEndian.PutUint16(out[4:6], uint16(len(out)-40))
	} else {
		if len(out) > 65535 {
			return nil, false, fmt.Errorf("packet too large: %d", len(out))
		}
		binary.BigEndian.PutUint16(out[2:4], uint16(len(out)))
		ipCsum := ipv4HeaderChecksum(out[:p.ipHdrLen])
		binary.BigEndian.PutUint16(out[10:12], ipCsum)
	}

	tcpCsum := tcpChecksum(p.isIPv6, out[:p.ipHdrLen], out[p.tcpOff:])
	binary.BigEndian.PutUint16(out[p.tcpOff+16:p.tcpOff+18], tcpCsum)
	return out, true, nil
}

// BuildInjectPacket builds a low-TTL spoofed PSH+ACK packet in response to an inbound SYN+ACK,
// destined back to the remote server.
func BuildInjectPacket(raw []byte, injectTTL uint8, payload []byte) (pkt []byte, dstIP []byte, isIPv6 bool, ok bool) {
	return BuildInjectPacketInto(raw, injectTTL, payload, nil)
}

// BuildInjectPacketInto builds the spoofed PSH+ACK packet using dst's backing capacity if sufficient.
func BuildInjectPacketInto(raw []byte, injectTTL uint8, payload []byte, dst []byte) (pkt []byte, dstIP []byte, isIPv6 bool, ok bool) {
	p, parsedOK := parseL3L4(raw)
	if !parsedOK {
		return nil, nil, false, false
	}

	flags := raw[p.tcpOff+13]
	if flags&(desyncTCPFlagSYN|desyncTCPFlagACK) != (desyncTCPFlagSYN | desyncTCPFlagACK) {
		return nil, nil, false, false
	}
	if !CheckInjectTTL(p.ttl, injectTTL) {
		return nil, nil, false, false
	}

	synSeq := binary.BigEndian.Uint32(raw[p.tcpOff+4 : p.tcpOff+8])
	synAck := binary.BigEndian.Uint32(raw[p.tcpOff+8 : p.tcpOff+12])
	srvPort := raw[p.tcpOff : p.tcpOff+2]
	cliPort := raw[p.tcpOff+2 : p.tcpOff+4]

	var ipLen int
	if p.isIPv6 {
		ipLen = 40
	} else {
		ipLen = 20
	}
	needLen := ipLen + 20 + len(payload)
	var out []byte
	if cap(dst) >= needLen {
		out = dst[:needLen]
	} else {
		out = make([]byte, needLen)
	}

	if p.isIPv6 {
		out[0] = 0x60
		binary.BigEndian.PutUint16(out[4:6], uint16(20+len(payload)))
		out[6] = 6 // IPPROTO_TCP
		out[7] = injectTTL
		copy(out[8:24], raw[24:40]) // new src = original dst (us)
		copy(out[24:40], raw[8:24]) // new dst = original src (server)
		dstIP = out[24:40]
	} else {
		clear(out[:20])
		out[0] = 0x45
		binary.BigEndian.PutUint16(out[2:4], uint16(len(out)))
		out[8] = injectTTL
		out[9] = 6                   // IPPROTO_TCP
		copy(out[12:16], raw[16:20]) // new src = original dst (us)
		copy(out[16:20], raw[12:16]) // new dst = original src (server)
		ipCsum := ipv4HeaderChecksum(out[:20])
		binary.BigEndian.PutUint16(out[10:12], ipCsum)
		dstIP = out[16:20]
	}

	tcp := out[ipLen:]
	clear(tcp[:20])
	copy(tcp[0:2], cliPort)
	copy(tcp[2:4], srvPort)
	binary.BigEndian.PutUint32(tcp[4:8], synAck)
	binary.BigEndian.PutUint32(tcp[8:12], synSeq+1)
	tcp[12] = 5 << 4 // 20-byte TCP header
	tcp[13] = desyncTCPFlagPSH | desyncTCPFlagACK
	binary.BigEndian.PutUint16(tcp[14:16], 65535)
	copy(tcp[20:], payload)

	tcpCsum := tcpChecksum(p.isIPv6, out[:ipLen], tcp)
	binary.BigEndian.PutUint16(tcp[16:18], tcpCsum)
	return out, dstIP, p.isIPv6, true
}
