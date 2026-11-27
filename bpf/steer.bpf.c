// SPDX-License-Identifier: (MIT OR GPL-2.0)
/*
 * anyproxy return-path steering (TC ingress).
 *
 * Every node announces the same egress IPs, so a reply to a flow opened by
 * node A may arrive at node B. On B's uplinks this program maps each inbound
 * packet to (egress IP, port block); when the block is leased to another node
 * the packet is handed to a collect_md GRE device with that node's unicast
 * address as tunnel destination. The owner's GRE device decapsulates it and
 * the inner packet reaches the local socket unchanged.
 *
 * The port is the destination port for TCP/UDP, and the source port of the
 * quoted datagram for ICMP errors (so PMTU discovery keeps working). Blocks of
 * this node, unleased blocks, fragments, extension headers and all other
 * traffic pass untouched. Layout and the block map are written by userspace.
 */
#include <linux/bpf.h>
#include <linux/pkt_cls.h>
#include <linux/if_ether.h>
#include <linux/in.h>
#include <linux/ip.h>
#include <linux/ipv6.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_endian.h>

#define IP_MF 0x2000
#define IP_OFFSET 0x1fff

/* <linux/icmp.h> drags in libc headers; ICMPv4 and ICMPv6 share this layout. */
struct icmp_head {
	__u8 type;
	__u8 code;
	__be16 checksum;
	__be32 rest;
};

#define ICMP_DEST_UNREACH 3
#define ICMP_TIME_EXCEEDED 11
#define ICMP_PARAMETERPROB 12
#define ICMPV6_DEST_UNREACH 1
#define ICMPV6_PARAMPROB 4

/* Shared with src/node/steer/linux.rs; keep layouts identical. */
struct config {
	__u32 enabled;
	__u32 port_start;
	__u32 port_end;
	__u32 block_size;
	__u32 tun4_ifindex;
	__u32 tun6_ifindex;
};

struct steer_key {
	__u8 addr[16]; /* egress IP; IPv4 as ::ffff:a.b.c.d */
	__u32 block;   /* (port - port_start) / block_size */
};

struct steer_target {
	__u8 addr[16]; /* owner's underlay address; IPv4 as ::ffff:a.b.c.d */
	__u32 ipv6;    /* underlay family: 0 = IPv4, 1 = IPv6 */
};

enum {
	STAT_STEERED,
	STAT_ICMP,
	STAT_ERROR,
	STAT_MAX,
};

struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, struct config);
} config SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 262144);
	__type(key, struct steer_key);
	__type(value, struct steer_target);
} steer SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__uint(max_entries, STAT_MAX);
	__type(key, __u32);
	__type(value, __u64);
} stats SEC(".maps");

static __always_inline void count(__u32 idx)
{
	__u64 *v = bpf_map_lookup_elem(&stats, &idx);

	if (v)
		*v += 1;
}

static __always_inline void map_v4(__u8 *dst, __be32 addr)
{
	__builtin_memset(dst, 0, 10);
	dst[10] = 0xff;
	dst[11] = 0xff;
	__builtin_memcpy(dst + 12, &addr, 4);
}

static __always_inline int ipv6_equal(const struct in6_addr *a, const struct in6_addr *b)
{
	return a->in6_u.u6_addr32[0] == b->in6_u.u6_addr32[0] &&
	       a->in6_u.u6_addr32[1] == b->in6_u.u6_addr32[1] &&
	       a->in6_u.u6_addr32[2] == b->in6_u.u6_addr32[2] &&
	       a->in6_u.u6_addr32[3] == b->in6_u.u6_addr32[3];
}

/* Both parsers fill key->addr with the destination (egress) IP and return the
 * egress-side port, or -1 when the packet carries none. */

static __always_inline int parse_ipv4(void *l3, void *end, struct steer_key *key, int *icmp)
{
	struct iphdr *ip = l3;

	if ((void *)(ip + 1) > end || ip->ihl < 5)
		return -1;
	/* Later fragments carry no ports; the first must stay with them. */
	if (ip->frag_off & bpf_htons(IP_MF | IP_OFFSET))
		return -1;
	map_v4(key->addr, ip->daddr);
	void *l4 = l3 + ip->ihl * 4;

	if (ip->protocol == IPPROTO_TCP || ip->protocol == IPPROTO_UDP) {
		__be16 *ports = l4;

		if ((void *)(ports + 2) > end)
			return -1;
		return bpf_ntohs(ports[1]);
	}
	if (ip->protocol != IPPROTO_ICMP)
		return -1;

	struct icmp_head *ic = l4;

	if ((void *)(ic + 1) > end)
		return -1;
	if (ic->type != ICMP_DEST_UNREACH && ic->type != ICMP_TIME_EXCEEDED &&
	    ic->type != ICMP_PARAMETERPROB)
		return -1;

	/* The quoted datagram was sent from the egress IP: steer by its source port. */
	struct iphdr *inner = (void *)(ic + 1);

	if ((void *)(inner + 1) > end || inner->ihl < 5 || inner->saddr != ip->daddr ||
	    (inner->frag_off & bpf_htons(IP_OFFSET)))
		return -1;
	if (inner->protocol != IPPROTO_TCP && inner->protocol != IPPROTO_UDP)
		return -1;

	__be16 *ports = (void *)inner + inner->ihl * 4;

	if ((void *)(ports + 2) > end)
		return -1;
	*icmp = 1;
	return bpf_ntohs(ports[0]);
}

static __always_inline int parse_ipv6(void *l3, void *end, struct steer_key *key, int *icmp)
{
	struct ipv6hdr *ip6 = l3;

	if ((void *)(ip6 + 1) > end)
		return -1;
	__builtin_memcpy(key->addr, &ip6->daddr, 16);
	void *l4 = ip6 + 1;

	if (ip6->nexthdr == IPPROTO_TCP || ip6->nexthdr == IPPROTO_UDP) {
		__be16 *ports = l4;

		if ((void *)(ports + 2) > end)
			return -1;
		return bpf_ntohs(ports[1]);
	}
	if (ip6->nexthdr != IPPROTO_ICMPV6)
		return -1;

	struct icmp_head *ic = l4;

	if ((void *)(ic + 1) > end)
		return -1;
	/* Error messages: destination unreachable, packet too big, time exceeded, parameter problem. */
	if (ic->type < ICMPV6_DEST_UNREACH || ic->type > ICMPV6_PARAMPROB)
		return -1;

	struct ipv6hdr *inner = (void *)(ic + 1);

	if ((void *)(inner + 1) > end || !ipv6_equal(&inner->saddr, &ip6->daddr))
		return -1;
	if (inner->nexthdr != IPPROTO_TCP && inner->nexthdr != IPPROTO_UDP)
		return -1;

	__be16 *ports = (void *)(inner + 1);

	if ((void *)(ports + 2) > end)
		return -1;
	*icmp = 1;
	return bpf_ntohs(ports[0]);
}

static __always_inline int forward(struct __sk_buff *skb, const struct config *cfg,
				   const struct steer_target *t, int icmp)
{
	struct bpf_tunnel_key tk = {};
	__u64 flags = BPF_F_ZERO_CSUM_TX;
	__u32 ifindex;

	if (t->ipv6) {
		__builtin_memcpy(tk.remote_ipv6, t->addr, 16);
		flags |= BPF_F_TUNINFO_IPV6;
		ifindex = cfg->tun6_ifindex;
	} else {
		__be32 v4;

		__builtin_memcpy(&v4, t->addr + 12, 4);
		tk.remote_ipv4 = bpf_ntohl(v4);
		ifindex = cfg->tun4_ifindex;
	}
	tk.tunnel_ttl = 64;
	/* The packet belongs to another node: delivering it here would make the
	 * local stack reset that node's flow, so drop it instead. */
	if (!ifindex || bpf_skb_set_tunnel_key(skb, &tk, sizeof(tk), flags) < 0) {
		count(STAT_ERROR);
		return TC_ACT_SHOT;
	}
	count(icmp ? STAT_ICMP : STAT_STEERED);
	return bpf_redirect(ifindex, 0);
}

SEC("classifier")
int steer_ingress(struct __sk_buff *skb)
{
	__u32 zero = 0;
	struct config *cfg = bpf_map_lookup_elem(&config, &zero);

	if (!cfg || !cfg->enabled || !cfg->block_size)
		return TC_ACT_OK;

	void *data = (void *)(long)skb->data;
	void *end = (void *)(long)skb->data_end;
	struct ethhdr *eth = data;

	if ((void *)(eth + 1) > end)
		return TC_ACT_OK;

	struct steer_key key = {};
	int icmp = 0;
	int port;

	if (eth->h_proto == bpf_htons(ETH_P_IP))
		port = parse_ipv4(eth + 1, end, &key, &icmp);
	else if (eth->h_proto == bpf_htons(ETH_P_IPV6))
		port = parse_ipv6(eth + 1, end, &key, &icmp);
	else
		return TC_ACT_OK;

	if (port < (int)cfg->port_start || port > (int)cfg->port_end)
		return TC_ACT_OK;
	key.block = ((__u32)port - cfg->port_start) / cfg->block_size;

	struct steer_target *t = bpf_map_lookup_elem(&steer, &key);

	if (!t)
		return TC_ACT_OK;
	return forward(skb, cfg, t, icmp);
}

char LICENSE[] SEC("license") = "Dual MIT/GPL";
