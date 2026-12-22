package main

import (
	"flag"
	"fmt"
	"regexp"
	"strings"
	"time"

	"github.com/sirupsen/logrus"
)

// Config 结构体保存所有应用配置
type Config struct {
	UserAgent                  string
	Port                       int
	LogLevel                   string
	ShowVer                    bool
	LogFile                    string
	Whitelist                  []string
	ForceReplace               bool
	EnableRegex                bool
	EnablePartialReplace       bool
	KeywordsList               []string
	UAPattern                  string
	UARegexp                   *regexp.Regexp
	CacheSize                  int
	BufferSize                 int
	PoolSize                   int
	IdleTimeout                time.Duration // 连接空闲超时时间 (0 禁用)
	FirewallUAWhitelist        []string      // 防火墙 UA 白名单
	EnableFirewallUABypass     bool          // 启用防火墙非 HTTP 绕过
	FirewallIPSetName          string        // 防火墙 set 名称
	FirewallType               string        // 防火墙类型 (ipt or nft)
	FirewallDropOnMatch        bool          // 防火墙匹配时断开连接
	FirewallNonHttpThreshold   int           // 防火墙非 HTTP 判定阈值
	FirewallTimeout            int           // 防火墙规则超时时间 (秒)
	FirewallDecisionDelay      time.Duration // 防火墙决策延迟时间
	FirewallHttpCooldownPeriod time.Duration // 防火墙 HTTP 冷却时间

	// IPv6 支持
	EnableIPv6 bool

	// L3/L4 防检测 (TCX eBPF)
	L3TTL        bool
	L3TTLValue   int
	L3IPID       bool
	L3TCPTS      bool
	L3TCPWin     bool
	L3BlockQUIC  bool
	L3Ifaces     string
	L3IfacesFile string

	// TCP Desync (DPI 对抗)
	DesyncReorder      bool
	DesyncReorderBytes int
	DesyncReorderPkts  int
	DesyncInject       bool
	DesyncInjectTTL    int
	DesyncReorderQueue int
	DesyncInjectQueue  int
}

func NewConfig() (*Config, error) {
	var (
		userAgent                  string
		port                       int
		logLevel                   string
		showVer                    bool
		forceReplace               bool
		enablePartialReplace       bool
		uaPattern                  string
		logFile                    string
		whitelistArg               string
		keywords                   string
		enableRegex                bool
		cacheSize                  int
		bufferSize                 int
		poolSize                   int
		idleTimeout                time.Duration
		firewallUAWhitelistArg     string
		enableFirewallUABypass     bool
		firewallIPSetName          string
		firewallType               string
		firewallDropOnMatch        bool
		firewallNonHttpThreshold   int
		firewallTimeout            int
		firewallDecisionDelay      time.Duration
		firewallHttpCooldownPeriod time.Duration
		enableIPv6                 bool
		l3TTL                      bool
		l3TTLValue                 int
		l3IPID                     bool
		l3TCPTS                    bool
		l3TCPWin                   bool
		l3BlockQUIC                bool
		l3Ifaces                   string
		l3IfacesFile               string
		desyncReorder              bool
		desyncReorderBytes         int
		desyncReorderPkts          int
		desyncInject               bool
		desyncInjectTTL            int
		desyncReorderQueue         int
		desyncInjectQueue          int
	)

	flag.StringVar(&userAgent, "u", "FFF", "User-Agent string")
	flag.IntVar(&port, "port", 8080, "TPROXY listen port")
	flag.StringVar(&logLevel, "loglevel", "info", "Log level (debug, info, warn, error)")
	flag.BoolVar(&showVer, "v", false, "Show version")
	flag.StringVar(&logFile, "log", "", "Log file path (e.g., /tmp/UAmask.log). Default is stdout.")
	flag.StringVar(&whitelistArg, "w", "", "Comma-separated User-Agent whitelist")

	// 匹配模式
	flag.BoolVar(&forceReplace, "force", false, "Force replace User-Agent (match_mode 'all')")
	flag.BoolVar(&enableRegex, "enable-regex", false, "Enable Regex matching mode")
	flag.StringVar(&keywords, "keywords", "iPhone,iPad,Android,Macintosh,Windows", "Comma-separated User-Agent keywords (default mode)")
	flag.StringVar(&uaPattern, "r", "(iPhone|iPad|Android|Macintosh|Windows|Linux|Apple|Mac OS X|Mobile)", "UA-Pattern (Regex)")
	flag.BoolVar(&enablePartialReplace, "s", false, "Enable Regex Partial Replace (regex mode + partial)")

	// 性能调优
	flag.IntVar(&cacheSize, "cache-size", 1000, "LRU cache size")
	flag.IntVar(&bufferSize, "buffer-size", 8192, "I/O buffer size (bytes)")
	flag.IntVar(&poolSize, "p", 0, "Worker pool size (0 or less = one goroutine per connection)")
	flag.DurationVar(&idleTimeout, "idle-timeout", defaultIdleTimeout, "Connection idle timeout duration (0 disables)")

	// 防火墙绕过
	flag.StringVar(&firewallUAWhitelistArg, "fw-ua-w", "", "Comma-separated User-Agent firewall whitelist keywords")
	flag.BoolVar(&enableFirewallUABypass, "fw-bypass", false, "Enable firewall bypass for non-HTTP traffic")
	flag.StringVar(&firewallIPSetName, "fw-set-name", "UAmask_bypass_set", "Firewall ipset/nfset name")
	flag.StringVar(&firewallType, "fw-type", "ipt", "Firewall type (ipt or nft)")
	flag.BoolVar(&firewallDropOnMatch, "fw-drop", false, "Drop connections that match firewall rules")

	flag.IntVar(&firewallNonHttpThreshold, "fw-nonhttp-threshold", 2, "Firewall non-HTTP traffic threshold")
	flag.IntVar(&firewallTimeout, "fw-timeout", 3600, "Firewall rule timeout in seconds")
	flag.DurationVar(&firewallDecisionDelay, "fw-decision-delay", 5*time.Second, "Firewall decision delay duration")
	flag.DurationVar(&firewallHttpCooldownPeriod, "fw-http-cooldown", 1*time.Hour, "Firewall HTTP cooldown period")

	flag.BoolVar(&enableIPv6, "enable-ipv6", false, "Enable IPv6 UA rewrite, offload, and L3 TCX eBPF")

	// L3/L4 TCX eBPF
	flag.BoolVar(&l3TTL, "l3-ttl", false, "Enable TCX eBPF IPv4 TTL rewrite")
	flag.IntVar(&l3TTLValue, "l3-ttl-value", 64, "Target IPv4 TTL value (1-255)")
	flag.BoolVar(&l3IPID, "l3-ipid", false, "Enable TCX eBPF IPv4 ID zeroing")
	flag.BoolVar(&l3TCPTS, "l3-tcpts", false, "Enable TCX eBPF TCP SYN Timestamp removal")
	flag.BoolVar(&l3TCPWin, "l3-tcpwin", false, "Enable TCX eBPF TCP SYN Window rewrite (65535)")
	flag.BoolVar(&l3BlockQUIC, "l3-block-quic", false, "Enable TCX eBPF egress UDP/443 QUIC blocking")
	flag.StringVar(&l3Ifaces, "l3-ifaces", "", "Comma-separated egress interfaces for TCX eBPF (empty = auto-detect default routes)")
	flag.StringVar(&l3IfacesFile, "l3-ifaces-file", "", "Optional file containing comma-separated WAN egress interfaces for TCX hot-reload")

	// TCP Desync
	flag.BoolVar(&desyncReorder, "desync-reorder", false, "Enable TCP fragmentation out-of-order desync (NFQUEUE)")
	flag.IntVar(&desyncReorderBytes, "desync-reorder-bytes", 1500, "Max conntrack bytes threshold for TCP reorder")
	flag.IntVar(&desyncReorderPkts, "desync-reorder-packets", 8, "Max conntrack packets threshold for TCP reorder")
	flag.BoolVar(&desyncInject, "desync-inject", false, "Enable TCP SYN-ACK confusion injection desync (NFQUEUE)")
	flag.IntVar(&desyncInjectTTL, "desync-inject-ttl", 3, "TTL/HopLimit for injected confusion packet (1-32)")
	flag.IntVar(&desyncReorderQueue, "desync-reorder-queue", DesyncReorderQueue, "NFQUEUE number for TCP reorder")
	flag.IntVar(&desyncInjectQueue, "desync-inject-queue", DesyncInjectQueue, "NFQUEUE number for TCP inject")

	flag.Parse()

	if idleTimeout < 0 {
		return nil, fmt.Errorf("invalid idle-timeout: %s (must be >= 0)", idleTimeout)
	}
	if l3TTLValue < 1 || l3TTLValue > 255 {
		return nil, fmt.Errorf("invalid l3-ttl-value: %d (must be 1..255)", l3TTLValue)
	}
	if desyncInjectTTL < 1 || desyncInjectTTL > 64 {
		return nil, fmt.Errorf("invalid desync-inject-ttl: %d (must be 1..64)", desyncInjectTTL)
	}
	if desyncReorderQueue < 1 || desyncReorderQueue > 65535 || desyncInjectQueue < 1 || desyncInjectQueue > 65535 {
		return nil, fmt.Errorf("invalid desync queue number")
	}

	cfg := &Config{
		UserAgent:                  userAgent,
		Port:                       port,
		LogLevel:                   logLevel,
		ShowVer:                    showVer,
		LogFile:                    logFile,
		ForceReplace:               forceReplace,
		EnableRegex:                enableRegex,
		EnablePartialReplace:       enablePartialReplace,
		CacheSize:                  cacheSize,
		BufferSize:                 bufferSize,
		PoolSize:                   poolSize,
		IdleTimeout:                idleTimeout,
		Whitelist:                  []string{},
		KeywordsList:               []string{},
		FirewallUAWhitelist:        []string{},
		EnableFirewallUABypass:     enableFirewallUABypass,
		FirewallIPSetName:          firewallIPSetName,
		FirewallType:               firewallType,
		FirewallDropOnMatch:        firewallDropOnMatch,
		FirewallNonHttpThreshold:   firewallNonHttpThreshold,
		FirewallTimeout:            firewallTimeout,
		FirewallDecisionDelay:      firewallDecisionDelay,
		FirewallHttpCooldownPeriod: firewallHttpCooldownPeriod,
		EnableIPv6:                 enableIPv6,
		L3TTL:                      l3TTL,
		L3TTLValue:                 l3TTLValue,
		L3IPID:                     l3IPID,
		L3TCPTS:                    l3TCPTS,
		L3TCPWin:                   l3TCPWin,
		L3BlockQUIC:                l3BlockQUIC,
		L3Ifaces:                   l3Ifaces,
		L3IfacesFile:               l3IfacesFile,
		DesyncReorder:              desyncReorder,
		DesyncReorderBytes:         desyncReorderBytes,
		DesyncReorderPkts:          desyncReorderPkts,
		DesyncInject:               desyncInject,
		DesyncInjectTTL:            desyncInjectTTL,
		DesyncReorderQueue:         desyncReorderQueue,
		DesyncInjectQueue:          desyncInjectQueue,
	}

	if whitelistArg != "" {
		for _, s := range strings.Split(whitelistArg, ",") {
			s = strings.TrimSpace(s)
			if s != "" {
				cfg.Whitelist = append(cfg.Whitelist, s)
			}
		}
	}

	if firewallUAWhitelistArg != "" {
		for _, s := range strings.Split(firewallUAWhitelistArg, ",") {
			s = strings.TrimSpace(s)
			if s != "" {
				cfg.FirewallUAWhitelist = append(cfg.FirewallUAWhitelist, s)
			}
		}
	}

	if cfg.Port < 1 || cfg.Port > 65535 {
		return nil, fmt.Errorf("invalid port: %d", cfg.Port)
	}
	if cfg.BufferSize < 1024 || cfg.BufferSize > 65536 {
		return nil, fmt.Errorf("invalid buffer size: %d", cfg.BufferSize)
	}
	if cfg.CacheSize < 0 {
		return nil, fmt.Errorf("invalid cache size: %d", cfg.CacheSize)
	}

	if cfg.EnableRegex {
		cfg.UAPattern = "(?i)" + uaPattern
		var err error
		cfg.UARegexp, err = regexp.Compile(cfg.UAPattern)
		if err != nil {
			return nil, fmt.Errorf("invalid User-Agent Regex Pattern: %w", err)
		}
	} else if !cfg.ForceReplace {
		for _, s := range strings.Split(keywords, ",") {
			s = strings.TrimSpace(s)
			if s != "" {
				cfg.KeywordsList = append(cfg.KeywordsList, s)
			}
		}
	}

	return cfg, nil
}

func (c *Config) LogConfig(version string) {
	logrus.Infof("UA-MASK v%s", version)
	logrus.Infof("Port: %d", c.Port)
	logrus.Infof("User-Agent: %s", c.UserAgent)
	logrus.Infof("Log level: %s", c.LogLevel)
	logrus.Infof("User-Agent Whitelist: %v", c.Whitelist)
	logrus.Infof("Cache Size: %d", c.CacheSize)
	logrus.Infof("Buffer Size: %d", c.BufferSize)
	logrus.Infof("Worker Pool Size: %d", c.PoolSize)
	logrus.Infof("Idle Timeout: %s", c.IdleTimeout)

	logrus.Infof("Firewall Type: %s", c.FirewallType)
	logrus.Infof("Firewall IPSet Name: %s", c.FirewallIPSetName)
	logrus.Infof("Firewall UA Whitelist: %v", c.FirewallUAWhitelist)
	logrus.Infof("Enable Firewall Non-HTTP Bypass: %v", c.EnableFirewallUABypass)
	logrus.Infof("Firewall Drop On Match: %v", c.FirewallDropOnMatch)
	logrus.Infof("Firewall Non-HTTP Threshold: %d", c.FirewallNonHttpThreshold)
	logrus.Infof("Firewall Rule Timeout (seconds): %d", c.FirewallTimeout)
	logrus.Infof("Firewall Decision Delay: %s", c.FirewallDecisionDelay)
	logrus.Infof("Firewall HTTP Cooldown Period: %s", c.FirewallHttpCooldownPeriod)
	logrus.Infof("Enable IPv6 Anti-Detection: %v", c.EnableIPv6)
	if c.L3IfacesFile != "" {
		logrus.Infof("L3 TCX eBPF: ifaces=%q ifaces_file=%q ipv6=%v ttl=%v(%d) ipid=%v tcpts=%v tcpwin=%v block_quic=%v",
			c.L3Ifaces, c.L3IfacesFile, c.EnableIPv6, c.L3TTL, c.L3TTLValue, c.L3IPID, c.L3TCPTS, c.L3TCPWin, c.L3BlockQUIC)
	} else {
		logrus.Infof("L3 TCX eBPF: ifaces=%q ipv6=%v ttl=%v(%d) ipid=%v tcpts=%v tcpwin=%v block_quic=%v",
			c.L3Ifaces, c.EnableIPv6, c.L3TTL, c.L3TTLValue, c.L3IPID, c.L3TCPTS, c.L3TCPWin, c.L3BlockQUIC)
	}
	logrus.Infof("TCP Desync: reorder=%v(bytes<%d,pkts<%d,q=%d) inject=%v(ttl=%d,q=%d)",
		c.DesyncReorder, c.DesyncReorderBytes, c.DesyncReorderPkts, c.DesyncReorderQueue,
		c.DesyncInject, c.DesyncInjectTTL, c.DesyncInjectQueue)

	if c.ForceReplace {
		logrus.Info("Mode: Force Replace (All)")
	} else if c.EnableRegex {
		logrus.Infof("Mode: Regex | Pattern: %s | Partial Replace: %v", c.UAPattern, c.EnablePartialReplace)
	} else {
		logrus.Infof("Mode: Keywords | Keywords: %v", c.KeywordsList)
	}
}
