//go:build linux

package main

import (
	"bufio"
	"fmt"
	"net"
	"os"
	"sort"
	"strconv"
	"strings"
	"sync"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
	"github.com/cilium/ebpf/rlimit"
	"github.com/sirupsen/logrus"
)

type attachedIface struct {
	index int
	links []link.Link
}

// L3TCManager manages lightweight TCX eBPF egress programs for IPv4/IPv6 L3/L4 normalization.
// Supports multiple WAN interfaces and SIGHUP hot-reloading on redial/ifindex change without restarting the proxy.
// eBPF bytecode originates from UA3F (GPL-3.0) with IPv6, 802.1Q VLAN, and L2 parsing enhancements.
type L3TCManager struct {
	mu            sync.Mutex
	cfg           *Config
	objs          *tcObjects
	progs         []tcProgItem
	featureLabels []string
	attached      map[string]attachedIface
	status        string
}

type tcProgItem struct {
	name string
	prog *ebpf.Program
}

func (cfg *Config) hasAnyL3Enabled() bool {
	return cfg.L3TTL || cfg.L3IPID || cfg.L3TCPTS || cfg.L3TCPWin || cfg.L3BlockQUIC
}

func shouldSkipL3Iface(name string) bool {
	if name == "" || name == "lo" || name == "br-lan" {
		return true
	}
	for _, prefix := range []string{
		"tailscale", "wg", "tun", "tap", "ifb", "docker", "veth",
		"nikki", "mihomo", "utun", "clash", "sing", "meta",
		"openclash", "passwall", "shadowsocks", "xray", "v2ray",
	} {
		if strings.HasPrefix(name, prefix) {
			return true
		}
	}
	return false
}

func parseIfaceList(raw string) []string {
	fields := strings.FieldsFunc(raw, func(r rune) bool {
		return r == ',' || r == ' ' || r == '\t' || r == '\n' || r == '\r' || r == ';'
	})
	seen := make(map[string]struct{}, len(fields))
	out := make([]string, 0, len(fields))
	for _, f := range fields {
		f = strings.TrimSpace(f)
		if f == "" {
			continue
		}
		if _, ok := seen[f]; ok {
			continue
		}
		seen[f] = struct{}{}
		out = append(out, f)
	}
	return out
}

func readL3IfacesFromFile(path string) string {
	if path == "" {
		return ""
	}
	b, err := os.ReadFile(path)
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(b))
}

func detectDefaultRouteIfaces(includeIPv6 bool) ([]string, error) {
	var ifaces []string
	seen := make(map[string]struct{})
	addIface := func(name string) {
		if shouldSkipL3Iface(name) {
			return
		}
		if _, ok := seen[name]; !ok {
			seen[name] = struct{}{}
			ifaces = append(ifaces, name)
		}
	}

	if f, err := os.Open("/proc/net/route"); err == nil {
		scanner := bufio.NewScanner(f)
		first := true
		for scanner.Scan() {
			line := strings.TrimSpace(scanner.Text())
			if first {
				first = false
				continue
			}
			if line == "" {
				continue
			}
			cols := strings.Fields(line)
			if len(cols) < 4 {
				continue
			}
			flagsVal, err := strconv.ParseUint(cols[3], 16, 32)
			if err == nil && cols[1] == "00000000" && (flagsVal&0x1) != 0 {
				addIface(cols[0])
			}
		}
		f.Close()
	}

	if includeIPv6 {
		if f, err := os.Open("/proc/net/ipv6_route"); err == nil {
			scanner := bufio.NewScanner(f)
			for scanner.Scan() {
				cols := strings.Fields(strings.TrimSpace(scanner.Text()))
				// /proc/net/ipv6_route: dst dst_plen src src_plen nh metric refcnt use flags dev
				if len(cols) >= 10 && cols[0] == "00000000000000000000000000000000" && cols[1] == "00" {
					flagsVal, err := strconv.ParseUint(cols[8], 16, 32)
					if err == nil && (flagsVal&0x1) != 0 {
						addIface(cols[9])
					}
				}
			}
			f.Close()
		}
	}

	return ifaces, nil
}

func resolveL3TargetIfaces(raw string, includeIPv6 bool) ([]net.Interface, error) {
	candidates := parseIfaceList(raw)
	if len(candidates) == 0 {
		detected, err := detectDefaultRouteIfaces(includeIPv6)
		if err != nil {
			logrus.Warnf("[L3-TCX] Failed to detect default route interfaces: %v", err)
		}
		candidates = detected
		if len(candidates) == 0 {
			candidates = []string{"wan"}
		}
	}

	var result []net.Interface
	for _, name := range candidates {
		if shouldSkipL3Iface(name) {
			logrus.Warnf("[L3-TCX] Skipping virtual/internal interface %q", name)
			continue
		}
		iface, err := net.InterfaceByName(name)
		if err != nil {
			logrus.Warnf("[L3-TCX] Interface %q not found: %v", name, err)
			continue
		}
		if iface.Flags&net.FlagLoopback != 0 {
			continue
		}
		result = append(result, *iface)
	}
	if len(result) == 0 {
		return nil, fmt.Errorf("no valid egress interface found (configured=%q)", raw)
	}
	return result, nil
}

func closeLinks(links []link.Link) error {
	var firstErr error
	for _, l := range links {
		if err := l.Close(); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	return firstErr
}

func (m *L3TCManager) effectiveIfacesRaw() string {
	if fromFile := readL3IfacesFromFile(m.cfg.L3IfacesFile); fromFile != "" {
		return fromFile
	}
	return m.cfg.L3Ifaces
}

// syncAttachments reconciles TCX egress links against the current WAN interface list.
// Caller must hold m.mu.
func (m *L3TCManager) syncAttachments() error {
	if m.objs == nil || len(m.progs) == 0 {
		return fmt.Errorf("ebpf objects not loaded")
	}

	raw := m.effectiveIfacesRaw()
	targets, resolveErr := resolveL3TargetIfaces(raw, m.cfg.EnableIPv6)
	desired := make(map[string]net.Interface, len(targets))
	for _, iface := range targets {
		desired[iface.Name] = iface
	}

	// Remove disappeared interfaces first.
	for name, cur := range m.attached {
		if _, keep := desired[name]; !keep {
			_ = closeLinks(cur.links)
			delete(m.attached, name)
			logrus.Infof("[L3-TCX] Detached removed interface %s (ifindex=%d)", name, cur.index)
		}
	}

	// Attach new interfaces or re-attach ones whose ifindex changed (e.g. PPPoE redial).
	var firstAttachErr error
	for _, iface := range targets {
		if cur, ok := m.attached[iface.Name]; ok && cur.index == iface.Index {
			continue
		}

		newLinks := make([]link.Link, 0, len(m.progs))
		var attachErr error
		for _, p := range m.progs {
			l, err := link.AttachTCX(link.TCXOptions{
				Interface: iface.Index,
				Program:   p.prog,
				Attach:    ebpf.AttachTCXEgress,
			})
			if err != nil {
				attachErr = fmt.Errorf("attach tcx %s on %s: %w", p.name, iface.Name, err)
				break
			}
			newLinks = append(newLinks, l)
		}
		if attachErr != nil {
			_ = closeLinks(newLinks)
			logrus.Warnf("[L3-TCX] %v (other interfaces unaffected)", attachErr)
			if firstAttachErr == nil {
				firstAttachErr = attachErr
			}
			continue
		}

		if old, ok := m.attached[iface.Name]; ok {
			_ = closeLinks(old.links)
			logrus.Infof("[L3-TCX] Re-attached %s (ifindex %d -> %d)", iface.Name, old.index, iface.Index)
		} else {
			logrus.Infof("[L3-TCX] Attached %s (ifindex=%d)", iface.Name, iface.Index)
		}
		m.attached[iface.Name] = attachedIface{index: iface.Index, links: newLinks}
	}

	family := "IPv4"
	if m.cfg.EnableIPv6 {
		family = "IPv4+IPv6"
	}

	if len(m.attached) == 0 {
		m.status = "waiting (no active WAN iface)"
		if resolveErr != nil {
			return resolveErr
		}
		if firstAttachErr != nil {
			return firstAttachErr
		}
		return fmt.Errorf("no valid egress interface attached (configured=%q)", raw)
	}

	names := make([]string, 0, len(m.attached))
	for name := range m.attached {
		names = append(names, name)
	}
	sort.Strings(names)

	m.status = fmt.Sprintf("active [%s] (%s: %s)", family, strings.Join(names, ","), strings.Join(m.featureLabels, ", "))
	return firstAttachErr
}

func StartL3TCManager(cfg *Config) (*L3TCManager, error) {
	if !cfg.hasAnyL3Enabled() {
		return &L3TCManager{status: "disabled"}, nil
	}

	if err := rlimit.RemoveMemlock(); err != nil {
		return &L3TCManager{status: fmt.Sprintf("error: remove memlock: %v", err)}, fmt.Errorf("remove memlock: %w", err)
	}

	spec, err := loadTc()
	if err != nil {
		return &L3TCManager{status: fmt.Sprintf("error: load ebpf: %v", err)}, fmt.Errorf("load tc spec: %w", err)
	}

	if targetTTL, ok := spec.Variables["target_ttl"]; ok {
		ttlVal := cfg.L3TTLValue
		if ttlVal < 1 || ttlVal > 255 {
			ttlVal = 64
		}
		if err := targetTTL.Set(uint8(ttlVal)); err != nil {
			return &L3TCManager{status: fmt.Sprintf("error: set target_ttl: %v", err)}, fmt.Errorf("set target_ttl: %w", err)
		}
	}

	if enableIPv6Var, ok := spec.Variables["enable_ipv6"]; ok {
		v6Val := uint8(0)
		if cfg.EnableIPv6 {
			v6Val = 1
		}
		if err := enableIPv6Var.Set(v6Val); err != nil {
			return &L3TCManager{status: fmt.Sprintf("error: set enable_ipv6: %v", err)}, fmt.Errorf("set enable_ipv6: %w", err)
		}
	}

	var objs tcObjects
	if err := spec.LoadAndAssign(&objs, nil); err != nil {
		return &L3TCManager{status: fmt.Sprintf("error: load objects: %v", err)}, fmt.Errorf("load tc objects: %w", err)
	}

	var progs []tcProgItem
	var featureLabels []string
	if cfg.L3TTL {
		progs = append(progs, tcProgItem{name: "set_ip_ttl", prog: objs.SetIpTtl})
		featureLabels = append(featureLabels, fmt.Sprintf("TTL=%d", cfg.L3TTLValue))
	}
	if cfg.L3IPID {
		progs = append(progs, tcProgItem{name: "set_ip_id_zero", prog: objs.SetIpIdZero})
		featureLabels = append(featureLabels, "IPID=0")
	}
	if cfg.L3TCPTS {
		progs = append(progs, tcProgItem{name: "clear_tcp_syn_ts", prog: objs.ClearTcpSynTs})
		featureLabels = append(featureLabels, "TCP-TS")
	}
	if cfg.L3TCPWin {
		progs = append(progs, tcProgItem{name: "set_tcp_syn_window", prog: objs.SetTcpSynWindow})
		featureLabels = append(featureLabels, "TCP-Win=65535")
	}
	if cfg.L3BlockQUIC {
		progs = append(progs, tcProgItem{name: "block_quic", prog: objs.BlockQuic})
		featureLabels = append(featureLabels, "Block-QUIC")
	}

	m := &L3TCManager{
		cfg:           cfg,
		objs:          &objs,
		progs:         progs,
		featureLabels: featureLabels,
		attached:      make(map[string]attachedIface),
	}

	syncErr := m.syncAttachments()
	if len(m.attached) > 0 {
		logrus.Infof("[L3-TCX] %s", m.status)
		return m, nil
	}
	// Keep m with loaded objs so a later SIGHUP Reload() can attach once a WAN interface comes up.
	return m, syncErr
}

// Reload reconciles TCX eBPF attachments after WAN interface changes (e.g. mwan3 / PPPoE redial).
func (m *L3TCManager) Reload() error {
	if m == nil {
		return nil
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.objs == nil {
		return nil
	}
	err := m.syncAttachments()
	logrus.Infof("[L3-TCX] Reload complete: %s", m.status)
	return err
}

func (m *L3TCManager) Status() string {
	if m == nil {
		return "disabled"
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.status == "" {
		return "disabled"
	}
	return m.status
}

func (m *L3TCManager) Close() error {
	if m == nil {
		return nil
	}
	m.mu.Lock()
	defer m.mu.Unlock()

	var firstErr error
	for name, cur := range m.attached {
		if err := closeLinks(cur.links); err != nil && firstErr == nil {
			firstErr = err
		}
		delete(m.attached, name)
	}
	if m.objs != nil {
		if err := m.objs.Close(); err != nil && firstErr == nil {
			firstErr = err
		}
		m.objs = nil
	}
	m.status = "disabled"
	return firstErr
}
