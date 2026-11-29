// xdp_osprey.c — OSPREY realtime XDP detection (monitor-first).
// Fresh implementation for OSPREY v0.3. Enrolled hosts only.
// Default mode is MONITOR: every packet passes, suspicious traffic
// produces a ringbuf event for the userspace monitor. ENFORCE mode
// (drop on a dynamic blocklist) is opt-in, TTL-bound, and only for
// sources already proposed as A1 by the decision engine.
// Build (target host, needs clang + libbpf-dev, kernel >= 5.15 with BTF):
//   clang -O2 -g -target bpf -c xdp_osprey.c -o xdp_osprey.o
// NOT compiled in the sandbox (no clang/libbpf there) — see edge/README.md.
#include <linux/bpf.h>
#include <linux/if_ether.h>
#include <linux/ip.h>
#include <linux/tcp.h>
#include <linux/udp.h>
#include <linux/in.h>
#include <bpf/bpf_helpers.h>

char LICENSE[] SEC("license") = "GPL";

#define MAX_ENTRIES 262144

struct event {
    __u32 src_ip;
    __u16 dst_port;
    __u8  protocol;
    __u8  flags;      // 1 = TCP SYN
    __u64 ts_ns;
};

/* mode: 0 = monitor (pass all), 1 = enforce (drop dynamic-blocked) */
struct { __uint(type, BPF_MAP_TYPE_ARRAY); __uint(max_entries, 1);
         __type(key, __u32); __type(value, __u32); } cfg SEC(".maps");
struct { __uint(type, BPF_MAP_TYPE_LRU_HASH); __uint(max_entries, MAX_ENTRIES);
         __type(key, __u32); __type(value, __u64); } block_dyn SEC(".maps");
struct { __uint(type, BPF_MAP_TYPE_LRU_HASH); __uint(max_entries, MAX_ENTRIES);
         __type(key, __u32); __type(value, __u64); } syn_count SEC(".maps");
struct { __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY); __uint(max_entries, 4);
         __type(key, __u32); __type(value, __u64); } stats SEC(".maps");
struct { __uint(type, BPF_MAP_TYPE_RINGBUF); __uint(max_entries, 1 << 24); } events SEC(".maps");

static __always_inline void bump(__u32 idx) {
    __u64 *v = bpf_map_lookup_elem(&stats, &idx);
    if (v) __sync_fetch_and_add(v, 1);
}

SEC("xdp")
int xdp_osprey(struct xdp_md *ctx) {
    void *data_end = (void *)(long)ctx->data_end;
    void *data = (void *)(long)ctx->data;
    struct ethhdr *eth = data;
    if ((void *)(eth + 1) > data_end) return XDP_PASS;
    if (eth->h_proto != __constant_htons(ETH_P_IP)) return XDP_PASS;
    struct iphdr *ip = (void *)(eth + 1);
    if ((void *)(ip + 1) > data_end) return XDP_PASS;
    if (ip->protocol != IPPROTO_TCP && ip->protocol != IPPROTO_UDP) return XDP_PASS;

    __u32 mode = 0, key0 = 0;
    __u32 *m = bpf_map_lookup_elem(&cfg, &key0);
    if (m) mode = *m;

    __u64 *blocked = bpf_map_lookup_elem(&block_dyn, &ip->saddr);
    if (blocked && mode == 1) { bump(1); return XDP_DROP; }

    __u16 dport = 0; __u8 is_syn = 0;
    if (ip->protocol == IPPROTO_TCP) {
        struct tcphdr *tcp = (void *)ip + ip->ihl * 4;
        if ((void *)(tcp + 1) > data_end) return XDP_PASS;
        dport = __bpf_ntohs(tcp->dest);
        is_syn = (tcp->syn && !tcp->ack) ? 1 : 0;
        if (is_syn) {
            __u64 one = 1, *c = bpf_map_lookup_elem(&syn_count, &ip->saddr);
            if (c) __sync_fetch_and_add(c, 1);
            else bpf_map_update_elem(&syn_count, &ip->saddr, &one, BPF_ANY);
        }
    } else {
        struct udphdr *udp = (void *)ip + ip->ihl * 4;
        if ((void *)(udp + 1) > data_end) return XDP_PASS;
        dport = __bpf_ntohs(udp->dest);
    }
    bump(0);
    struct event *e = bpf_ringbuf_reserve(&events, sizeof(*e), 0);
    if (e) {
        e->src_ip = ip->saddr; e->dst_port = dport;
        e->protocol = ip->protocol; e->flags = is_syn;
        e->ts_ns = bpf_ktime_get_ns();
        bpf_ringbuf_submit(e, 0);
    }
    return XDP_PASS;
}
