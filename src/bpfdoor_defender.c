#include "vmlinux.h"
#include <bpf/bpf_endian.h>
#include <bpf/bpf_helpers.h>
#include "packet.h"

SEC("xdp")
int bpfdoor_defender(struct xdp_md *ctx) {
     if (!is_ipv4(ctx))
         return XDP_PASS;

     if (!is_udp_packet(ctx))
         return XDP_PASS;

    if (is_ip_fragmented(ctx))
        return XDP_PASS;

     if (is_bpfdoor_magic(ctx)) {
         bpf_printk("BPFDOOR: Magic packet detected! DROP");
         return XDP_DROP;
     }

     return XDP_PASS;
}

char LICENSE[] SEC("license") = "Dual BSD/GPL";
