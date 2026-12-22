// +build ignore

#include <linux/bpf.h>
#include <linux/pkt_cls.h>

#include <linux/if_ether.h>
#include <linux/in.h>
#include <linux/ppp_defs.h>
#include <linux/ip.h>
#include <linux/ipv6.h>
#include <linux/tcp.h>
#include <linux/udp.h>

#include <bpf/bpf_endian.h>
#include <bpf/bpf_helpers.h>

#define MAX_TCP_OPT_LEN 40
#define IP_TTL_DEFAULT 64
#define IP_TTL_MIN 10
#define DESYNC_INJECT_MARK 0x0c910000U
#define DESYNC_INJECT_MASK 0xffff0000U
#define MAX_L2_OFFSET 64
#define MAX_L3_OFFSET 128

#ifndef ETH_P_8021Q
#define ETH_P_8021Q 0x8100
#endif

#ifndef ETH_P_IPV6
#define ETH_P_IPV6 0x86DD
#endif

#ifndef ETH_P_PPP_SES
#define ETH_P_PPP_SES 0x8864
#endif

#ifndef PPP_IPV6
#define PPP_IPV6 0x0057
#endif

#ifndef IPPROTO_ICMPV6
#define IPPROTO_ICMPV6 58
#endif

volatile const __u8 target_ttl = IP_TTL_DEFAULT;
volatile const __u8 enable_ipv6 = 0;

struct pppoe_hdr {
    __u8 ver_type;
    __u8 code;
    __be16 sid;
    __be16 length;
} __attribute__((packed));

struct vlan_hdr_ebpf {
    __be16 tci;
    __be16 encap_proto;
} __attribute__((packed));

static __always_inline int parse_l2(struct __sk_buff* skb, __u32* off, __u16* proto)
{
    struct ethhdr eth;
    if (bpf_skb_load_bytes(skb, 0, &eth, sizeof(eth)) == 0) {
        __u16 eth_proto = bpf_ntohs(eth.h_proto);
        __u32 l2_off = sizeof(eth);

        if (eth_proto == ETH_P_8021Q) {
            struct vlan_hdr_ebpf vlan;
            if (bpf_skb_load_bytes(skb, l2_off, &vlan, sizeof(vlan)) == 0) {
                eth_proto = bpf_ntohs(vlan.encap_proto);
                l2_off += sizeof(vlan);
            }
        }

        if (eth_proto == ETH_P_IP) {
            __u8 vhl = 0;
            if (bpf_skb_load_bytes(skb, l2_off, &vhl, sizeof(vhl)) == 0 &&
                (vhl >> 4) == 4 && (vhl & 0x0f) >= 5) {
                *proto = ETH_P_IP;
                *off = l2_off;
                return 0;
            }
        } else if (eth_proto == ETH_P_IPV6) {
            __u8 vtc = 0;
            if (bpf_skb_load_bytes(skb, l2_off, &vtc, sizeof(vtc)) == 0 &&
                (vtc >> 4) == 6) {
                *proto = ETH_P_IPV6;
                *off = l2_off;
                return 0;
            }
        } else if (eth_proto == ETH_P_PPP_SES) {
            struct pppoe_hdr pppoe;
            if (bpf_skb_load_bytes(skb, l2_off, &pppoe, sizeof(pppoe)) == 0 &&
                pppoe.ver_type == 0x11 && pppoe.code == 0x00) {
                l2_off += sizeof(pppoe);
                __u8 ppp0 = 0;
                if (bpf_skb_load_bytes(skb, l2_off, &ppp0, sizeof(ppp0)) == 0) {
                    __u16 ppp_proto = 0;
                    if (ppp0 & 0x01) {
                        ppp_proto = ppp0;
                        l2_off += 1;
                    } else {
                        __u8 ppp1 = 0;
                        if (bpf_skb_load_bytes(skb, l2_off + 1, &ppp1, sizeof(ppp1)) == 0) {
                            ppp_proto = ((__u16)ppp0 << 8) | ppp1;
                            l2_off += 2;
                        }
                    }
                    if (ppp_proto == PPP_IP) {
                        *proto = ETH_P_IP;
                        *off = l2_off;
                        return 0;
                    } else if (ppp_proto == PPP_IPV6) {
                        *proto = ETH_P_IPV6;
                        *off = l2_off;
                        return 0;
                    }
                }
            }
        }
    }

    // Fallback for raw L3 tc paths (e.g. ppp / tunnel without Ethernet header)
    __u16 skb_proto = bpf_ntohs((__u16)skb->protocol);
    if (skb_proto == ETH_P_IP) {
        __u8 vhl = 0;
        if (bpf_skb_load_bytes(skb, 0, &vhl, sizeof(vhl)) == 0 &&
            (vhl >> 4) == 4 && (vhl & 0x0f) >= 5) {
            *proto = ETH_P_IP;
            *off = 0;
            return 0;
        }
    } else if (skb_proto == ETH_P_IPV6) {
        __u8 vtc = 0;
        if (bpf_skb_load_bytes(skb, 0, &vtc, sizeof(vtc)) == 0 &&
            (vtc >> 4) == 6) {
            *proto = ETH_P_IPV6;
            *off = 0;
            return 0;
        }
    }

    return -1;
}

static __always_inline int parse_ipv4_hdr(struct __sk_buff* skb, __u32 off, struct iphdr* ip_out, int* ip_hlen_out)
{
    if (off > MAX_L2_OFFSET)
        return -1;

    struct iphdr ip;
    if (bpf_skb_load_bytes(skb, off, &ip, sizeof(ip)) < 0)
        return -1;

    if (ip.version != 4)
        return -1;

    int ip_hlen = ip.ihl * 4;
    if (ip_hlen < (int)sizeof(ip) || ip_hlen > 60)
        return -1;

    if (skb->len < off + (__u32)ip_hlen)
        return -1;

    *ip_out = ip;
    *ip_hlen_out = ip_hlen;
    return 0;
}

static __always_inline int parse_ipv4_proto(struct __sk_buff* skb, __u32* off, __u8 want_proto, struct iphdr* ip_out)
{
    struct iphdr ip;
    int ip_hlen = 0;
    if (parse_ipv4_hdr(skb, *off, &ip, &ip_hlen) < 0)
        return -1;

    if (ip.protocol != want_proto)
        return -1;

    __u16 frag = bpf_ntohs(ip.frag_off);
    if (frag & 0x3FFF)
        return -1;

    *ip_out = ip;
    *off += (__u32)ip_hlen;
    return 0;
}

static __always_inline int parse_ipv6_hdr(struct __sk_buff* skb, __u32 off, struct ipv6hdr* ip6_out)
{
    if (off > MAX_L2_OFFSET)
        return -1;

    struct ipv6hdr ip6;
    if (bpf_skb_load_bytes(skb, off, &ip6, sizeof(ip6)) < 0)
        return -1;

    if (ip6.version != 6)
        return -1;

    *ip6_out = ip6;
    return 0;
}

static __always_inline int parse_ipv6_proto(struct __sk_buff* skb, __u32* off, __u8 want_proto, struct ipv6hdr* ip6_out)
{
    struct ipv6hdr ip6;
    if (parse_ipv6_hdr(skb, *off, &ip6) < 0)
        return -1;

    if (ip6.nexthdr != want_proto)
        return -1;

    *ip6_out = ip6;
    *off += sizeof(ip6);
    return 0;
}

static __always_inline int parse_tcp_hdr(struct __sk_buff* skb, __u32 off,
    struct tcphdr* tcp_out,
    int* opt_off_out, int* opt_len_out)
{
    if (off > MAX_L3_OFFSET)
        return -1;

    struct tcphdr tcp;
    if (bpf_skb_load_bytes(skb, off, &tcp, sizeof(tcp)) < 0)
        return -1;

    int tcp_hlen = tcp.doff * 4;
    if (tcp_hlen < (int)sizeof(tcp) || tcp_hlen > 60)
        return -1;

    if (skb->len < off + (__u32)tcp_hlen)
        return -1;

    *tcp_out = tcp;
    *opt_off_out = (int)off + (int)sizeof(tcp);
    *opt_len_out = tcp_hlen - (int)sizeof(tcp);
    return 0;
}

static __always_inline int is_first_syn(const struct tcphdr* tcp)
{
    return tcp->syn && !tcp->ack;
}

static __always_inline void clear_tcp_ts_option(struct __sk_buff* skb, int opt_off, int opt_len, int csum_off)
{
    if (opt_len < 10)
        return;

    int i = 0;

    for (int iter = 0; iter < MAX_TCP_OPT_LEN; iter++) {
        if (i >= opt_len)
            break;

        __u8 kind = 0;
        if (bpf_skb_load_bytes(skb, opt_off + i, &kind, 1) < 0)
            break;

        if (kind == 0)
            break;

        if (kind == 1) {
            i++;
            continue;
        }

        if (i + 1 >= opt_len)
            break;

        __u8 len = 0;
        if (bpf_skb_load_bytes(skb, opt_off + i + 1, &len, 1) < 0)
            break;

        if (len < 2)
            break;

        if (i + len > opt_len)
            break;

        if (kind == 8 && len == 10) {
            __be16 old_words[5];
            __u8 nops[10];

            if (bpf_skb_load_bytes(skb, opt_off + i, old_words, sizeof(old_words)) < 0)
                break;

            __builtin_memset(nops, 1, sizeof(nops));
            (void)bpf_skb_store_bytes(skb, opt_off + i, nops, sizeof(nops), 0);

            for (int w = 0; w < 5; w++) {
                __be16 new_word = bpf_htons(0x0101);
                (void)bpf_l4_csum_replace(skb, csum_off, old_words[w], new_word, sizeof(new_word));
            }
            break;
        }

        i += len;
    }
}

SEC("tc/egress")
int clear_tcp_syn_ts(struct __sk_buff* skb)
{
    __u32 off = 0;
    __u16 proto = 0;

    if (parse_l2(skb, &off, &proto) < 0)
        return TCX_NEXT;

    if (proto == ETH_P_IP) {
        struct iphdr ip;
        if (parse_ipv4_proto(skb, &off, IPPROTO_TCP, &ip) < 0)
            return TCX_NEXT;
    } else if (proto == ETH_P_IPV6) {
        if (!enable_ipv6)
            return TCX_NEXT;
        struct ipv6hdr ip6;
        if (parse_ipv6_proto(skb, &off, IPPROTO_TCP, &ip6) < 0)
            return TCX_NEXT;
    } else {
        return TCX_NEXT;
    }

    struct tcphdr tcp;
    int opt_off = 0, opt_len = 0;
    if (parse_tcp_hdr(skb, off, &tcp, &opt_off, &opt_len) < 0)
        return TCX_NEXT;

    if (!is_first_syn(&tcp))
        return TCX_NEXT;

    clear_tcp_ts_option(skb, opt_off, opt_len, (int)off + (int)offsetof(struct tcphdr, check));
    return TCX_NEXT;
}

SEC("tc/egress")
int set_tcp_syn_window(struct __sk_buff* skb)
{
    __u32 off = 0;
    __u16 proto = 0;

    if (parse_l2(skb, &off, &proto) < 0)
        return TCX_NEXT;

    if (proto == ETH_P_IP) {
        struct iphdr ip;
        if (parse_ipv4_proto(skb, &off, IPPROTO_TCP, &ip) < 0)
            return TCX_NEXT;
    } else if (proto == ETH_P_IPV6) {
        if (!enable_ipv6)
            return TCX_NEXT;
        struct ipv6hdr ip6;
        if (parse_ipv6_proto(skb, &off, IPPROTO_TCP, &ip6) < 0)
            return TCX_NEXT;
    } else {
        return TCX_NEXT;
    }

    struct tcphdr tcp;
    int opt_off = 0, opt_len = 0;
    if (parse_tcp_hdr(skb, off, &tcp, &opt_off, &opt_len) < 0)
        return TCX_NEXT;

    if (!is_first_syn(&tcp))
        return TCX_NEXT;

    __be16 old_window = tcp.window;
    __be16 new_window = bpf_htons(65535);

    if (old_window == new_window)
        return TCX_NEXT;

    (void)bpf_l4_csum_replace(skb, off + offsetof(struct tcphdr, check),
        old_window, new_window, sizeof(new_window));
    (void)bpf_skb_store_bytes(skb, off + offsetof(struct tcphdr, window),
        &new_window, sizeof(new_window), 0);

    return TCX_NEXT;
}

SEC("tc/egress")
int set_ip_id_zero(struct __sk_buff* skb)
{
    if ((skb->mark & DESYNC_INJECT_MASK) == DESYNC_INJECT_MARK)
        return TCX_NEXT;

    __u32 off = 0;
    __u16 proto = 0;

    if (parse_l2(skb, &off, &proto) < 0)
        return TCX_NEXT;

    if (proto != ETH_P_IP)
        return TCX_NEXT;

    struct iphdr ip;
    int ip_hlen = 0;
    if (parse_ipv4_hdr(skb, off, &ip, &ip_hlen) < 0)
        return TCX_NEXT;

    if (ip.id == 0)
        return TCX_NEXT;

    __u16 old_id = ip.id;
    __u16 new_id = 0;

    bpf_l3_csum_replace(skb, off + offsetof(struct iphdr, check), old_id, new_id, 2);
    (void)bpf_skb_store_bytes(skb, off + offsetof(struct iphdr, id),
        &new_id, sizeof(new_id), BPF_F_RECOMPUTE_CSUM);

    return TCX_NEXT;
}

SEC("tc/egress")
int set_ip_ttl(struct __sk_buff* skb)
{
    if ((skb->mark & DESYNC_INJECT_MASK) == DESYNC_INJECT_MARK)
        return TCX_NEXT;

    __u32 off = 0;
    __u16 proto = 0;

    if (parse_l2(skb, &off, &proto) < 0)
        return TCX_NEXT;

    if (proto == ETH_P_IP) {
        struct iphdr ip;
        int ip_hlen = 0;
        if (parse_ipv4_hdr(skb, off, &ip, &ip_hlen) < 0)
            return TCX_NEXT;

        if (ip.ttl == target_ttl || ip.ttl < IP_TTL_MIN)
            return TCX_NEXT;

        __u8 new_ttl = target_ttl;
        __u16 old_ttl = bpf_htons((__u16)ip.ttl << 8);
        __u16 new_ttl_word = bpf_htons((__u16)new_ttl << 8);

        bpf_l3_csum_replace(skb, off + offsetof(struct iphdr, check),
            old_ttl, new_ttl_word, sizeof(new_ttl_word));
        (void)bpf_skb_store_bytes(skb, off + offsetof(struct iphdr, ttl),
            &new_ttl, sizeof(new_ttl), BPF_F_RECOMPUTE_CSUM);

        return TCX_NEXT;
    }

    if (proto == ETH_P_IPV6) {
        if (!enable_ipv6)
            return TCX_NEXT;

        struct ipv6hdr ip6;
        if (parse_ipv6_hdr(skb, off, &ip6) < 0)
            return TCX_NEXT;

        // Preserve ICMPv6 (NDP RS/RA/NS/NA requires hop_limit=255), multicast (ff00::/8), and link-local (fe80::/10)
        if (ip6.nexthdr == IPPROTO_ICMPV6)
            return TCX_NEXT;

        __u8 d0 = ip6.daddr.in6_u.u6_addr8[0];
        __u8 d1 = ip6.daddr.in6_u.u6_addr8[1];
        if (d0 == 0xff || (d0 == 0xfe && (d1 & 0xc0) == 0x80))
            return TCX_NEXT;

        if (ip6.hop_limit == target_ttl || ip6.hop_limit < IP_TTL_MIN)
            return TCX_NEXT;

        __u8 new_ttl = target_ttl;
        (void)bpf_skb_store_bytes(skb, off + offsetof(struct ipv6hdr, hop_limit),
            &new_ttl, sizeof(new_ttl), 0);

        return TCX_NEXT;
    }

    return TCX_NEXT;
}

SEC("tc/egress")
int block_quic(struct __sk_buff* skb)
{
    __u32 off = 0;
    __u16 proto = 0;

    if (parse_l2(skb, &off, &proto) < 0)
        return TCX_NEXT;

    if (proto == ETH_P_IP) {
        struct iphdr ip;
        if (parse_ipv4_proto(skb, &off, IPPROTO_UDP, &ip) < 0)
            return TCX_NEXT;
    } else if (proto == ETH_P_IPV6) {
        if (!enable_ipv6)
            return TCX_NEXT;

        struct ipv6hdr ip6;
        if (parse_ipv6_proto(skb, &off, IPPROTO_UDP, &ip6) < 0)
            return TCX_NEXT;
    } else {
        return TCX_NEXT;
    }

    if (off > MAX_L3_OFFSET)
        return TCX_NEXT;

    struct udphdr udp;
    if (bpf_skb_load_bytes(skb, off, &udp, sizeof(udp)) < 0)
        return TCX_NEXT;

    if (bpf_ntohs(udp.dest) == 443)
        return TCX_DROP;

    return TCX_NEXT;
}

char LICENSE[] SEC("license") = "GPL";
