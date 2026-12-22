# UA-Mask

<!-- PROJECT SHIELDS -->
[![GitHub Release][release-shield]][release-url]
[![Branch][branch-shield]][repo-url]
[![GPL-3.0 License][license-shield]][license-url]

<p align="center">
  <img src="./docs/img/screenshot_luci.png" alt="UA-Mask LuCI 界面截图" width="760">
</p>

<p align="center">
  面向 OpenWrt / ImmortalWrt 的高性能、低内存透明防检测代理<br />
  集 <strong>HTTP User-Agent 改写</strong> · <strong>TCX eBPF L3/L4 特征统一</strong> · <strong>轻量级 TCP Desync</strong> · <strong>IPv6 NAT66/PD 适配</strong> 于一体
  <br />
  <br />
  <a href="https://github.com/leafwords/UA-Mask/blob/openwrt-0.4.4-tcx/docs/tutorial.md"><strong>查看基础教程 »</strong></a>
  ·
  <a href="https://github.com/leafwords/UA-Mask/issues">报告 Bug</a>
  ·
  <a href="https://github.com/Zesuy/UA-Mask">上游原版 UA-Mask</a>
</p>

---

## 项目简介

`UA-Mask` 最初用于解决校园网等环境对多终端共享上网的 HTTP `User-Agent` 检测问题。当前维护分支 `openwrt-0.4.4-tcx` 在原版 `UA-Mask` 的透明代理与动态流量卸载基础上，补齐了内核态 L3/L4 指纹统一、轻量级 DPI 对抗、IPv6 支持与低内存硬路由稳定性优化：

- **硬路由友好**：针对 `128MB–256MB` 内存设备（如 MT7621 / `mipsel_24kc`）深度调优，控制常驻内存、GC 与线程数量，避免高并发 P2P/游戏场景下卡顿或 OOM。
- **软路由/ARM 高效**：在 `aarch64` 与 x86 设备上借助零拷贝 `splice(2)` 与无状态 TCX eBPF，保持低延迟、高吞吐。
- **开箱即用**：自动管理 `fw4`（nftables）或 `fw3`（iptables）规则，并提供完整 LuCI 界面与实时统计面板。

---

## 核心特性

### 1. L7 HTTP 透明 UA 改写与智能流量卸载
- **防火墙双栈兼容**：自动识别并使用 `fw4`（nftables）或 `fw3`（iptables）。
- **三种匹配模式 + LRU 缓存**：支持 `keywords`（关键词，最快推荐）、`regex`（正则全量或局部替换）、`all`（全部替换），配合 LRU 缓存（实机命中率通常在 90% 以上）。
- **智能非 HTTP 流量卸载**：通过有界 `nft set`（最大 4096 条目）/`ipset` 动态旁路非 HTTP 连接，支持首包特征快速旁路与低延迟判定（默认阈值 `2` / 延迟 `5s`），并自动保护 `80/8080/8081` 等常见 HTTP 端口防止漏改。
- **高随机端口绕行**：默认启用 `bypass_high_ports`，在内核防火墙层直接放行目的端口 `>= 10000` 的 TCP 流量（BT/P2P/游戏等），降低代理压力。
- **低内存零拷贝转发**：采用 `io.CopyBuffer` + `sync.Pool` 复用小块缓冲；非 HTTP 或缓冲 flush 后走底层 `*net.TCPConn` 的 Linux `splice(2)` 零拷贝路径；配合 `SyscallConn.Control` 保留非阻塞 IO（实机线程数稳定在 ~9–15）。
- **调度与资源保护**：默认以 `nice 10` 启动，按性能档位自动注入 `GOGC` 与 `GOMEMLIMIT`（`Low: 32MiB` / `Medium: 48MiB` / `High: 64MiB`，也可在 LuCI **高级设置** 中直接自定义或设为 `0`/`off` 关闭）；受保护 HTTP 端口拥有独立池配额；默认连接空闲超时 `90s`。

### 2. L3/L4 内核态防检测（TCX eBPF）
- **无状态零 BPF Map**：使用 `SEC("tc/egress")` 挂载到 WAN 出站接口（需 Linux `6.6+` 内核），零额外常驻内存，不干扰 SQM / CAKE。
- **默认开启的改写项**：
  - **固定 TTL / HopLimit**：默认统一为 `64`（自动放行 ICMPv6 NDP、组播与链路本地报文）；
  - **IPv4 Identification 清零**：消除多主机递增 IPID 特征；
  - **清除 TCP SYN Timestamp**：将 TCP SYN 首包的 Timestamp 选项替换为 NOP，消除开机时长时钟指纹；
  - **统一 TCP SYN 初始窗口**：统一改写为 `65535`。
- **可选功能**：支持阻断 QUIC（出站 `UDP/443`，强制回退 TCP HTTPS；不影响 Tailscale `UDP/41641` 或 DHCPv6）。
- **链路兼容**：自动识别普通以太网与 PPPoE 封装。

### 3. 轻量级 TCP Desync（DPI 对抗，可选）
- **零 `gopacket` 极简实现**：使用 `sync.Pool` 复用改包/造包切片，默认关闭，按需启用。
- **两种模式**：
  - **TCP 分片乱序发射（Reorder，NFQUEUE `10901`）**：对命中端口的前导小包拆分重传以干扰 DPI；
  - **TCP 混淆注入（Inject，NFQUEUE `10902`）**：收到远端 `SYN+ACK` 时注入低 TTL（默认 `3`）伪造包，通过 `mark 0xc91`（配合 `raw output notrack`）已与内置 TCX 固定 TTL 自动跳过兼容共存。
- **低风险默认范围**：默认 `desync_ports` 为 `80,443`，自动跳过内网、Tailscale、已卸载目标以及 `22/12032/51080/51090` 端口。

### 4. IPv6 与多插件共存
- **IPv6 防检测（默认关闭）**：启用后同步支持 IPv6 明文 HTTP UA 改写、IPv6 流量卸载与 TCX eBPF 规则；已适配校园网 NAT66 与前缀委派（PD），自动追加 LAN 口 IPv6 前缀绕行并放行 NDP / 链路本地。
- **Tailscale 开箱兼容**：默认 `bypass_ips` 已包含 `10.0.0.0/8`、`100.64.0.0/10` 等内网与 CGNAT/Tailscale 保留段，`UAmask_output_after` 与 Desync 规则均自动排除 `tailscale*` 接口。
- **与 Nikki（Mihomo）/ OpenClash 共存**：
  - 规则表隔离（`UAmask` 使用 `inet fw4` 独立链），`tcp_mode=redirect` 模式下可稳定共存，且保留对 `fake-ip`（`198.18.0.0/16`）的拦截可避免部分 `DIRECT` 明文 HTTP 泄露真实 UA（此时请勿将 `services/UAmask` 加入代理的排除列表）；
  - 若需同时开启 `desync` 且代理节点使用 TCP `80/443` 端口，建议评估节点建连延迟或将节点端口与 `desync_ports` 错开。

---

## 安装

### 方式一：安装预编译包

前往 [Releases 页面](https://github.com/leafwords/UA-Mask/releases) 下载对应架构的安装包。

> 若使用 `fw3`（iptables）并希望启用流量卸载，请先安装 `ipset`；若需启用 TCP Desync，请确认已安装 `kmod-nft-queue`。

**OpenWrt 24.10 及以前（`opkg` / `.ipk`）：**
```sh
opkg update
opkg install UAmask_*.ipk
# 仅 iptables (fw3) 用户且需要流量卸载时
opkg install ipset
```

**ImmortalWrt / OpenWrt 25.12 及以后（`apk` / `.apk`）：**
```sh
apk add --allow-untrusted UAmask-*.apk
```

### 方式二：源码编译

将本仓库克隆到 OpenWrt / ImmortalWrt 编译树的 `package/` 目录（仓库默认分支已设为 `openwrt-0.4.4-tcx`）：

```sh
git clone https://github.com/leafwords/UA-Mask.git package/UAmask
make package/UAmask/compile -j$(nproc)
```

编译产物位于 `bin/packages/<arch>/base/`（`.ipk` 或 `.apk`）。

> 若修改了 `src/tc.c`，需使用 `clang` 重新生成大小端目标文件 `src/tc_bpfel.{go,o}` 与 `src/tc_bpfeb.{go,o}`。

---

## 快速上手与性能预设

1. 打开 LuCI：**服务 -> UA-Mask**。
2. 根据设备内存选择**性能预设**（默认 `Low`）：

| 预设 | 适用设备 | 最大并发连接 | 默认 `GOMEMLIMIT` | 说明 |
| :--- | :--- | :--- | :--- | :--- |
| `Low`（默认） | `128MB / 256MB` 硬路由（如 MT7621） | `200` | `32MiB` | 低内存优先，配合默认跳过高随机端口 |
| `Medium` | `256MB – 512MB` 路由器（如 IPQ60xx / IPQ807x） | `500` | `48MiB` | 性能与内存均衡 |
| `High` | `1GB+` 或 x86 软路由 | `1000` | `64MiB` | 高吞吐优先 |
| `custom` | 高级用户 | 自定义 | `48MiB`（默认） | 可手动调整缓冲区大小、协程池、LRU 缓存与 `GOGC` |

> 在 **高级设置 -> Go 内存软上限 (GOMEMLIMIT)** 中可于任意预设下独立覆盖该值（例如填 `64MiB` 或纯数字 `64`），留空则自动跟随预设，填 `0` 或 `off` 表示不限制。

3. 勾选 **启用** 并点击 **保存并应用**。
4. 验证效果：
   - 在 LuCI **状态** 区域确认 `运行状态` 为 `运行中`，并检查 `总缓存率`、`L3 防检测 (eBPF)`（应显示 `active [IPv4]` 等）及 `TCP Desync (DPI)` 状态；
   - 使用局域网设备访问明文 HTTP 的 UA 检测页（如 `http://ua.233996.xyz/`），确认 UA 已替换为设定值（HTTPS 流量经 TLS 加密，外部不可见 UA，仅受 L3/L4 防检测保护）。

---

## 常见问题（Q&A）

**1. 256MB 硬路由（如 MT7621）推荐怎么配？**
- 保持默认 `operating_profile='Low'`、`bypass_high_ports='1'`、`idle_timeout='90s'`、`enable_firewall_set='1'`；
- 如非必要，将 `desync_ports` 保持默认的 `80,443`（切勿留空，否则 BT/P2P 流量会全部进入 NFQUEUE）；
- 启用后可将 `desync_reorder` / `desync_inject` 按实际网络检测强度逐项开启观察。

**2. 内核版本低于 Linux 6.6 能用吗？**
- 可以。L7 HTTP 透明 UA 改写、LRU 缓存与动态流量卸载均不依赖 TCX eBPF；仅内核态 `L3 防检测 (TCX eBPF)` 模块需要 Linux `6.6+`。

**3. 与 Nikki（Mihomo）/ OpenClash / Tailscale 共存需要注意什么？**
- `Tailscale`：默认已自动绕行 `100.64.0.0/10` 与 `tailscale*` 接口，无需额外配置。
- `Nikki（Mihomo）`：`tcp_mode=redirect` 下可稳定共存。若开启 `UAmask` 拦截 `fake-ip`（`198.18.0.0/16`）用于防止直连域名泄露明文 UA，请勿将 `services/UAmask` 加入 Nikki 的路由器排除列表；如需切换 `tcp_mode=tun` 并开启 `desync_inject`，需避免代理规则改写 `mark 0xc91`。
- `OpenClash`：建议保持 `proxy_host` 关闭或配合 OpenClash 的绕过大陆/代理本机策略合理分流，避免重复拦截。

---

## 致谢与来源

本项目基于以下开源项目演进与重构，衷心感谢各位作者及社区贡献者的工作：

- **UA-Mask（原版）** — 作者：[Zesuy](https://github.com/Zesuy)
  - 仓库：<https://github.com/Zesuy/UA-Mask>
  - 许可证：`GPL-3.0`
- **UA3F** — 作者：[SunBK201](https://github.com/SunBK201)
  - 仓库：<https://github.com/SunBK201/UA3F>
  - 许可证：`GPL-3.0`
- **UA2F** — 作者：[Zxilly](https://github.com/Zxilly)
  - 仓库：<https://github.com/Zxilly/UA2F>
  - 许可证：`GPL-3.0`

## 许可证

本项目遵循 [GNU General Public License v3.0 (GPL-3.0)](https://github.com/leafwords/UA-Mask/blob/openwrt-0.4.4-tcx/LICENSE) 开源。若仓库中存在任何署名或归属标注疏漏，欢迎通过 Issue 或 PR 指正。

<!-- MARKDOWN LINKS & IMAGES -->
[release-shield]: https://img.shields.io/github/v/release/leafwords/UA-Mask?style=flat
[release-url]: https://github.com/leafwords/UA-Mask/releases
[branch-shield]: https://img.shields.io/badge/branch-openwrt--0.4.4--tcx-brightgreen?style=flat
[license-shield]: https://img.shields.io/github/license/leafwords/UA-Mask?style=flat
[repo-url]: https://github.com/leafwords/UA-Mask
[license-url]: https://github.com/leafwords/UA-Mask/blob/openwrt-0.4.4-tcx/LICENSE
