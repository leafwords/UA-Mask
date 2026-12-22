local uci = require("luci.model.uci").cursor()
local nixio = require("nixio")
local luci_sys = require("luci.sys")

local stats_cache = nil
local stats_file = "/tmp/UAmask.stats"

local function get_stats()
    if stats_cache then
        return stats_cache
    end

    local f = io.open(stats_file, "r")
    if not f then
        return {}
    end

    stats_cache = {}
    for line in f:lines() do
        local key, val = line:match("([^:]+):(.*)")
        if key and val then
            stats_cache[key] = val
        end
    end
    f:close()
    return stats_cache
end

UAmask = Map("UAmask",
    "UA-MASK",
    [[
    <style>
    .cbi-value-field > br:has(+ .cbi-value-description) {
        display: none !important;
    }
    </style>
        <a href="https://github.com/leafwords/UA-Mask" target="_blank">版本：0.4.4-r9 (Multi-WAN + TCX-L3 + Desync + IPv6)</a>
        <br>
        用于修改 User-Agent 的透明代理（REDIRECT + TCX eBPF L3 防检测）。
        <br>
    ]]
)

enable = UAmask:section(NamedSection, "enabled", "UAmask", "状态")
main = UAmask:section(NamedSection, "main", "UAmask", "设置")

enable:option(Flag, "enabled", "启用")
status = enable:option(DummyValue, "status", "运行状态")
status.rawhtml = true
status.cfgvalue = function(self, section)
    local pid = luci_sys.exec("pidof UAmask")
    if pid == "" then
        return "<span style='color:red'>未运行</span>"
    else
        return "<span style='color:green'>运行中</span>"
    end
end

stats_display = enable:option(DummyValue, "stats_display", "运行统计")
stats_display.rawhtml = true
stats_display.cfgvalue = function(self, section)
    local pid = luci_sys.exec("pidof UAmask")
    if pid == "" then
        return "<em>(服务未运行时不统计)</em>"
    end

    local stats = get_stats()

    local connections = stats["current_connections"] or "0"
    local total_reqs  = stats["total_requests"] or "0"
    local rps         = stats["rps"] or "0.00"

    local modified    = stats["successful_modifications"] or "0"
    local passthrough = stats["direct_passthrough"] or "0"
    local rule_proc   = stats["rule_processing"] or "0"

    local cache_mod   = stats["cache_hit_modify"] or "0"
    local cache_pass  = stats["cache_hit_pass"] or "0"
    local cache_ratio = stats["total_cache_ratio"] or "0.00"
    local l3_status   = stats["l3_status"] or "disabled"
    local desync_st   = stats["desync_status"] or "disabled"
    local v6_enabled  = uci:get("UAmask", "main", "enable_ipv6") == "1" and "已启用 (NAT66/PD)" or "已关闭 (默认)"

    return string.format(
        "<b>当前连接:</b> %s | <b>请求总数:</b> %s | <b>处理速率:</b> %s RPS<br>" ..
        "<b>成功修改:</b> %s | <b>直接放行:</b> %s | <b>规则处理:</b> %s<br>" ..
        "<b>缓存(修改):</b> %s | <b>缓存(放行):</b> %s | <b>总缓存率:</b> %s%%<br>" ..
        "<b>IPv6 防检测:</b> %s | <b>L3 防检测 (eBPF):</b> %s<br>" ..
        "<b>TCP Desync (DPI):</b> %s",
        connections, total_reqs, rps,
        modified, passthrough, rule_proc,
        cache_mod, cache_pass, cache_ratio,
        v6_enabled, l3_status, desync_st
    )
end

main:tab("general", "常规设置")
main:tab("network", "网络与防火墙")
main:tab("l3rewrite", "L3 防检测 (eBPF)")
main:tab("advanced", "高级设置")
main:tab("softlog", "应用日志")

-- === Tab 1: 常规设置（UA 相关）===
enable_ipv6 = main:taboption("general", Flag, "enable_ipv6", "启用 IPv6 防检测")
enable_ipv6.default = 0
enable_ipv6.rmempty = false
enable_ipv6.description = "默认关闭。启用后将同时拦截 IPv6 明文 HTTP 改写 UA、启用 IPv6 流量卸载，并将「L3 防检测 (eBPF)」规则同步应用到 IPv6（已适配校园网 NAT66 与 PD 前缀委派场景，自动放行 ICMPv6 NDP/链路本地/LAN 前缀与 Tailscale）。"

operating_profile = main:taboption("general", ListValue, "operating_profile", "性能预设",
    "选择性能预设。<br>" ..
    "<b>Low：</b> 适合 128MB/256MB 路由器，支持并发 200 连接<br>" ..
    "<b>Medium：</b> 适合 256MB-512MB 路由器，支持并发 500 连接<br>" ..
    "<b>High：</b> 适合软路由或 1GB 以上路由器，支持并发 1000 连接<br>" ..
    "<b>注意：</b> 超出连接池上限时将快速拒绝超额新连接（不会阻塞整个代理或造成全网断流）。"
)
operating_profile:value("Low", "低(Low)")
operating_profile:value("Medium", "中(Medium)")
operating_profile:value("High", "高(High)")
operating_profile:value("custom", "自定义")
operating_profile.default = "Low"

buffer_size = main:taboption("general", Value, "buffer_size", "I/O 缓冲区大小（字节）")
buffer_size:depends("operating_profile", "custom")
buffer_size.datatype = "uinteger"
buffer_size.default = "8192"
buffer_size.description = "每个连接使用的缓冲区大小，单位为字节。较大的缓冲区有助于提升吞吐性能。"

pool_size = main:taboption("general", Value, "pool_size", "工作协程池大小")
pool_size:depends("operating_profile", "custom")
pool_size.datatype = "uinteger"
pool_size.default = "0"
pool_size.description = "工作协程池的大小。设为 0 则每个连接创建协程，使用协程池会限制最大并发，但能减少 GC。<br>最大 RAM 估计：pool_size*(2*buffer_size) + cache_ram。"

cache_size = main:taboption("general", Value, "cache_size", "LRU 缓存大小")
cache_size:depends("operating_profile", "custom")
cache_size.datatype = "uinteger"
cache_size.default = "1000"
cache_size.description = "LRU 缓存大小。缓存更大命中率更高，预估每 1000 条占用约 300KB 内存。"

gogc_value = main:taboption("general", Value, "gogc_value", "Go 垃圾回收参数（GOGC）")
gogc_value:depends("operating_profile", "custom")
gogc_value.datatype = "uinteger"
gogc_value.default = "100"
gogc_value.description = "Go 语言的垃圾回收参数（默认 100）。"

idle_timeout = main:taboption("general", Value, "idle_timeout", "连接空闲超时")
idle_timeout.default = "90s"
idle_timeout.placeholder = "90s"
idle_timeout.description = "单条连接无任何数据收发超过该时间后自动断开释放协程（防止僵尸连接占满连接池）。支持 Go 时长格式如 60s、90s、3m，填 0 表示禁用。"

ua = main:taboption("general", Value, "ua", "User-Agent 标识")
ua.default = "FFF"
ua.description = "用于替换的 User-Agent 字符串。"

match_mode = main:taboption("general", ListValue, "match_mode", "匹配规则",
    "定义如何确定哪些流量需要被修改。")
match_mode:value("keywords", "基于关键词（最快，推荐）")
match_mode:value("regex", "基于正则表达式（灵活）")
match_mode:value("all", "修改所有流量（强制）")
match_mode.default = "keywords"

keywords = main:taboption("general", Value, "keywords", "关键词列表")
keywords:depends("match_mode", "keywords")
keywords.default = "Windows,Linux,Android,iPhone,Macintosh,iPad,OpenHarmony"
keywords.description = "当 UA 包含列表中的任意关键词时，替换整个 UA 为目标值。用逗号分隔。"

ua_regex = main:taboption("general", Value, "ua_regex", "正则表达式")
ua_regex:depends("match_mode", "regex")
ua_regex.default = "(iPhone|iPad|Android|Macintosh|Windows|Linux)"
ua_regex.description = "用于匹配需要替换的 User-Agent 的正则表达式（默认忽略大小写）。"

replace_method = main:taboption("general", ListValue, "replace_method", "替换方式")
replace_method:depends("match_mode", "regex")
replace_method:value("full", "完整替换")
replace_method:value("partial", "部分替换（仅替换匹配内容）")
replace_method.default = "full"
replace_method.description = "<b>完整替换：</b> 将整个 UA 替换为新值。<br><b>部分替换：</b> 仅将 UA 中被正则匹配到的部分替换为新值。"

whitelist = main:taboption("general", Value, "whitelist", "User-Agent 白名单")
whitelist.placeholder = ""
whitelist.description = "指定不进行替换的 User-Agent，用逗号分隔（如：MicroMessenger Client,ByteDancePcdn）。"

-- === Tab 2: 网络与防火墙 ===
port = main:taboption("network", Value, "port", "监听端口")
port.default = "12032"
port.datatype = "port"

iface = main:taboption("network", Value, "iface", "监听接口")
iface.default = "br-lan"
iface.description = "指定监听的 LAN 口。"

enable_firewall_set = main:taboption("network", Flag, "enable_firewall_set", "启用流量卸载")
enable_firewall_set.default = 0
enable_firewall_set.description = "启用后，将动态绕过非 HTTP 目的 IP:端口，直接回退内核转发；常用 HTTP 端口（80/8080/8081）会被自动排除，避免混合协议端口导致 UA 泄露。"

Firewall_ua_bypass = main:taboption("network", Flag, "Firewall_ua_bypass", "绕过非http流量")
Firewall_ua_bypass:depends("enable_firewall_set", "1")
Firewall_ua_bypass.description = "启用后，绕过使用非 HTTP 流量的 IP 和端口（自动排除 80/8080/8081）。"

Firewall_ua_whitelist = main:taboption("network", Value, "Firewall_ua_whitelist", "UA 关键词白名单")
Firewall_ua_whitelist:depends("enable_firewall_set", "1")
Firewall_ua_whitelist.placeholder = ""
Firewall_ua_whitelist.description = "指定不通过 UAmask 代理的 UA 关键词（流量卸载），用逗号分隔（如：Valve/Steam,360pcdn）。"

Firewall_drop_on_match = main:taboption("network", Flag, "Firewall_drop_on_match", "匹配时断开连接")
Firewall_drop_on_match:depends("enable_firewall_set", "1")
Firewall_drop_on_match.description = "启用后，当流量匹配 UA 白名单规则时，将直接断开连接，强制其重新建立连接绕过 UAmask。"

proxy_host = main:taboption("network", Flag, "proxy_host", "代理主机流量")
proxy_host.description = "启用后将代理主机自身的流量（已自动排除 tailscale* 出站接口及私有/CGNAT 网段）。"

bypass_gid = main:taboption("network", Value, "bypass_gid", "绕过 GID")
bypass_gid:depends("proxy_host", "1")
bypass_gid.default = "65533"
bypass_gid.datatype = "uinteger"
bypass_gid.description = "用于绕过 TPROXY 自身流量的 GID。"

bypass_ports = main:taboption("network", Value, "bypass_ports", "绕过目标端口")
bypass_ports.placeholder = "22 443"
bypass_ports.description = "豁免的目标端口，用空格分隔（如：22 443）。提示：启用 TCX eBPF L3 防检测后，绕过代理的 443 流量仍会在出站时统一 L3/L4 特征。"

bypass_high_ports = main:taboption("network", Flag, "bypass_high_ports", "跳过高随机端口 (>=10000)")
bypass_high_ports.default = 1
bypass_high_ports.rmempty = false
bypass_high_ports.description = "默认开启。在内核防火墙层直接放行目的端口 >= 10000 的 TCP 流量（BT/P2P/游戏等），彻底避免随机高端口占满代理协程池与内存，同时完整保留 80/8080/8081 等常见 HTTP 端口。"

bypass_ips = main:taboption("network", Value, "bypass_ips", "绕过目标 IPv4")
bypass_ips.default = "10.0.0.0/8 100.64.0.0/10 127.0.0.0/8 169.254.0.0/16 172.16.0.0/12 192.168.0.0/16"
bypass_ips.description = "豁免的目标 IPv4/CIDR 列表，用空格分隔（默认已包含内网及 Tailscale 100.64.0.0/10 网段；启用 Desync 时也会自动跳过）。"

auth_ips = main:taboption("network", Value, "auth_ips", "校园网认证服务器 IP")
auth_ips.default = ""
auth_ips.placeholder = "例如: 202.114.0.10 172.16.254.1"
auth_ips.description = "公网或内网校园网 Portal/认证服务器 IP 或 CIDR（空格或逗号分隔），同时绕过 HTTP UA 改写与 TCP Desync（兼容 Dr.COM / 深澜 Srun / 锐捷 / 浏览器 Portal 等；私网地址默认已在绕过列表中）。"

bypass_ips6 = main:taboption("network", Value, "bypass_ips6", "绕过目标 IPv6")
bypass_ips6:depends("enable_ipv6", "1")
bypass_ips6.default = "::1/128 fe80::/10 fc00::/7 ff00::/8"
bypass_ips6.description = "豁免的目标 IPv6/CIDR 列表，用空格分隔（默认已包含链路本地、ULA/NAT66 与 Tailscale fd7a:: 网段，并会自动追加 LAN 口 PD 公网前缀）。"

-- === Tab 3: L3 防检测 (TCX eBPF) ===
l3_ifaces = main:taboption("l3rewrite", Value, "l3_ifaces", "出站接口",
    "挂载 TCX eBPF 的 WAN 出站接口（留空自动探测全部 WAN：兼容单 WAN、<code>mwan3</code> 多口负载均衡与单线多拨 <code>pppoe-*</code>，且重拨后通过 hotplug 发送 <code>SIGHUP</code> 无感热重挂；如需手动指定，用逗号分隔如 <code>wan,wan2,pppoe-wan1</code>）。自动跳过 br-lan / lo / tailscale* / nikki* / mihomo* / ifb*。需要 Linux 6.6+ 内核支持 TCX。")
l3_ifaces.default = ""
l3_ifaces.placeholder = "留空自动探测全部 WAN (支持 mwan3 / 单线多拨)"

l3_rewrite_ttl = main:taboption("l3rewrite", Flag, "l3_rewrite_ttl", "改写 IPv4 TTL / IPv6 HopLimit",
    "在内核态 TCX egress 将出站 IPv4 TTL（开启 IPv6 防检测时同步改写 IPv6 Hop Limit，自动放行 ICMPv6 NDP/组播/链路本地）统一为固定值（0 额外常驻内存，不干扰 SQM）。")
l3_rewrite_ttl.default = 0

l3_rewrite_ttl_value = main:taboption("l3rewrite", Value, "l3_rewrite_ttl_value", "目标 TTL / HopLimit 值")
l3_rewrite_ttl_value:depends("l3_rewrite_ttl", "1")
l3_rewrite_ttl_value.datatype = "range(1,255)"
l3_rewrite_ttl_value.default = "64"
l3_rewrite_ttl_value.description = "固定目标 TTL 值（范围 1-255，常见单机 Linux/Android/iOS 为 64）。"

l3_rewrite_ipid = main:taboption("l3rewrite", Flag, "l3_rewrite_ipid", "IPv4 Identification 清零",
    "在内核态 TCX egress 将出站 IPv4 报文的 ID 字段置 0 并重算校验和，消除多主机递增 IPID 特征（IPv6 无此字段，自动跳过）。")
l3_rewrite_ipid.default = 0

l3_rewrite_tcpts = main:taboption("l3rewrite", Flag, "l3_rewrite_tcpts", "清除 TCP Timestamp 选项",
    "在内核态 TCX egress 将出站 IPv4（及启用 IPv6 后的 IPv6）TCP SYN 首包中的 Timestamp 选项替换为 NOP，消除多主机开机时长时钟指纹。")
l3_rewrite_tcpts.default = 0

l3_rewrite_tcpwin = main:taboption("l3rewrite", Flag, "l3_rewrite_tcpwin", "统一 TCP SYN 初始窗口 (65535)",
    "在内核态 TCX egress 将出站 IPv4（及启用 IPv6 后的 IPv6）TCP SYN 首包的初始窗口统一改写为 65535。")
l3_rewrite_tcpwin.default = 0

l3_rewrite_block_quic = main:taboption("l3rewrite", Flag, "l3_rewrite_block_quic", "阻断 QUIC (出站 UDP/443)",
    "丢弃出站 UDP 443 数据包（支持 IPv4/IPv6）以强制回退 TCP HTTPS。仅拦截目的端口 443，不影响 Tailscale (UDP 41641) 或 DHCPv6。")
l3_rewrite_block_quic.default = 0

desync_reorder = main:taboption("l3rewrite", Flag, "desync_reorder", "TCP 分片乱序发射",
    "TCP 分片乱序发射，用于对抗 DPI 检测（命中端口的新建连接首包因依赖重传可能增加约 1 RTT~200ms 延迟；已自动放行内网与 Tailscale）。")
desync_reorder.default = 0

desync_reorder_bytes = main:taboption("l3rewrite", Value, "desync_reorder_bytes", "分片乱序字节阈值")
desync_reorder_bytes:depends("desync_reorder", "1")
desync_reorder_bytes.datatype = "min(64)"
desync_reorder_bytes.default = "1500"
desync_reorder_bytes.description = "仅对单条连接累计出站字节数小于此值的前导数据包生效（默认 1500，稳态下载零影响）。"

desync_reorder_packets = main:taboption("l3rewrite", Value, "desync_reorder_packets", "分片乱序包数阈值")
desync_reorder_packets:depends("desync_reorder", "1")
desync_reorder_packets.datatype = "min(1)"
desync_reorder_packets.default = "8"
desync_reorder_packets.description = "仅对单条连接前 N 个出站包生效（默认 8）。"

desync_inject = main:taboption("l3rewrite", Flag, "desync_inject", "TCP 混淆注入",
    "启用 TCP 混淆注入，用于对抗 DPI 检测（本插件内置固定 TTL 已按 mark 0xc91 自动放行注入包可共存；注意若叠加其他第三方 nftables 固定 TTL 规则则会冲突）。")
desync_inject.default = 0

desync_inject_ttl = main:taboption("l3rewrite", Value, "desync_inject_ttl", "混淆注入 TTL / HopLimit")
desync_inject_ttl:depends("desync_inject", "1")
desync_inject_ttl.datatype = "range(1,32)"
desync_inject_ttl.default = "3"
desync_inject_ttl.description = "虚假干扰包的 TTL / HopLimit（默认 3，使干扰包仅污染校园网前几跳旁路 DPI 后即过期丢弃，不抵达对端服务器）。"

desync_ports = main:taboption("l3rewrite", Value, "desync_ports", "Desync 生效端口")
desync_ports.default = "80,443"
desync_ports.placeholder = "80,443"
desync_ports.description = "默认 80,443 仅对 HTTP/HTTPS 生效；留空则对除内网、Tailscale、已卸载及 22/12032/51080/51090 之外的所有 TCP 端口生效（注意：在 128-256MB 路由器上留空会让 BT/P2P 流量全部进入 NFQUEUE 导致 CPU 与内存剧增）。"

-- === Tab 4: 高级设置 ===
gomemlimit = main:taboption("advanced", Value, "gomemlimit", "Go 内存软上限 (GOMEMLIMIT)")
gomemlimit.placeholder = "留空按预设 (Low:32MiB / Medium:48MiB / High:64MiB)"
gomemlimit.rmempty = true
gomemlimit.description = "自定义 Go 运行时内存软上限（例如 <code>32MiB</code>、<code>64MiB</code>、<code>128MiB</code>；填纯数字默认按 MiB 解析）。留空自动跟随性能预设，填 <code>0</code> 或 <code>off</code> 表示不限制。"
gomemlimit.validate = function(self, value)
    if not value or value == "" then
        return ""
    end
    local v = value:gsub("^%s+", ""):gsub("%s+$", "")
    if v == "" then
        return ""
    end
    local lower = v:lower()
    if lower == "0" or lower == "off" or lower == "none" then
        return v
    end
    if v:match("^[1-9]%d*$") then
        return v
    end
    local num, unit = v:match("^([1-9]%d*)([A-Za-z]+)$")
    if num and unit then
        local u = unit:upper()
        if u == "B" or u == "K" or u == "KB" or u == "KIB"
            or u == "M" or u == "MB" or u == "MIB"
            or u == "G" or u == "GB" or u == "GIB"
            or u == "T" or u == "TB" or u == "TIB" then
            return v
        end
    end
    return nil, "格式无效，请填写如 32MiB / 64MiB / 128（默认 MiB），留空按预设，或填 off 关闭"
end

firewall_advanced_settings = main:taboption("advanced", Flag, "firewall_advanced_settings", "决策器设置")
firewall_advanced_settings.description = "启用后，您可以自定义流量卸载中决策器的参数"

firewall_nonhttp_threshold = main:taboption("advanced", Value, "firewall_nonhttp_threshold", "非 HTTP 判定阈值")
firewall_nonhttp_threshold:depends("firewall_advanced_settings", "1")
firewall_nonhttp_threshold.datatype = "min(1)"
firewall_nonhttp_threshold.default = 2
firewall_nonhttp_threshold.description = "在将一个 IP+端口 确认为非 HTTP 流量之前，需要连续检测到的非 HTTP 连接次数（最小为 1）。"

firewall_decision_delay = main:taboption("advanced", Value, "firewall_decision_delay", "决策延迟时间（秒）")
firewall_decision_delay:depends("firewall_advanced_settings", "1")
firewall_decision_delay.datatype = "min(5)"
firewall_decision_delay.default = 5
firewall_decision_delay.description = "达到验证阈值后，观察多久才做出绕过决策。单位为秒（不能低于 5 秒）。"

firewall_timeout = main:taboption("advanced", Value, "firewall_timeout", "防火墙规则超时（秒）")
firewall_timeout:depends("firewall_advanced_settings", "1")
firewall_timeout.datatype = "min(60)"
firewall_timeout.default = 3600
firewall_timeout.description = "添加到 ipset/nfset 中的规则的超时时间。单位为秒（最小 60，默认 3600 即 1 小时）。"

-- === Tab 5: 应用日志 ===
log_level = main:taboption("softlog", ListValue, "log_level", "日志等级")
log_level.default = "info"
log_level:value("debug", "调试（debug）")
log_level:value("info", "信息（info）")
log_level:value("warn", "警告（warn）")
log_level:value("error", "错误（error）")
log_level:value("fatal", "致命（fatal）")
log_level:value("panic", "崩溃（panic）")

log_file = main:taboption("softlog", Value, "log_file", "应用日志路径")
log_file.placeholder = "/tmp/UAmask/UAmask.log"
log_file.description = "指定 Go 程序运行时日志的输出文件路径。留空将禁用文件日志。"

softlog = main:taboption("softlog", TextValue, "log_display", "")
softlog.readonly = true
softlog.rows = 30
softlog.write = function() end
softlog.remove = function() end
softlog.cfgvalue = function(self, section)
    local log_file_path = self.map:get("main", "log_file")
    if not log_file_path or log_file_path == "" then
        return "（未配置应用日志文件路径）"
    end
    return luci.sys.exec("tail -n 200 \"" .. log_file_path .. "\" 2>/dev/null")
end

local clear_btn = main:taboption("softlog", Button, "clear_log", "清空应用日志")
clear_btn.inputstyle = "reset"
clear_btn.write = function(self, section)
    local log_file_path = self.map:get(section, "log_file")
    if log_file_path and log_file_path ~= "" and nixio.fs.access(log_file_path) then
        luci.sys.exec("> \"" .. log_file_path .. "\"")
    end
end

local apply = luci.http.formvalue("cbi.apply")
if apply then
    local enabled_form_value = luci.http.formvalue("cbid.UAmask.enabled.enabled")

    local pid = luci_sys.exec("pidof UAmask")
    local is_running = (pid ~= "" and pid ~= nil)

    if enabled_form_value == "1" then
        if is_running then
            luci.sys.call("/etc/init.d/UAmask reload >/dev/null 2>&1")
        else
            luci.sys.call("/etc/init.d/UAmask start >/dev/null 2>&1")
        end
    else
        luci.sys.call("/etc/init.d/UAmask stop >/dev/null 2>&1")
    end
end

return UAmask
