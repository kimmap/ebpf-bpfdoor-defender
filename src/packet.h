
#define ETH_P_IP	0x0800
#define IPPROTO_UDP         17
#define IP_FRAG_MASK        0x1FFF
#define BPFDOOR_MAGIC       0x7255
#define IP_MF               0x2000

static __always_inline unsigned short is_ipv4(struct xdp_md *ctx) {

    void *data = (void *)(long)ctx->data;
    void *data_end = (void *)(long)ctx->data_end;

    struct ethhdr *eth = data;
    if (data + sizeof(struct ethhdr) > data_end)
        return 0;

    return (bpf_ntohs(eth->h_proto) == ETH_P_IP);
}

static __always_inline unsigned short is_udp_packet(struct xdp_md *ctx) {

    void *data = (void *)(long)ctx->data;
    void *data_end = (void *)(long)ctx->data_end;

    struct ethhdr *eth = data;
    if (data + sizeof(struct ethhdr) > data_end)
        return 0;

    if (bpf_ntohs(eth->h_proto) != ETH_P_IP)
        return 0;

    struct iphdr *iph = data + sizeof(struct ethhdr);
    if (data + sizeof(struct ethhdr) + sizeof(struct iphdr) > data_end)
        return 0;

    return (iph->protocol == IPPROTO_UDP);
}

static __always_inline unsigned short is_ip_fragmented(struct xdp_md *ctx) {

    void *data = (void *)(long)ctx->data;
    void *data_end = (void *)(long)ctx->data_end;

    struct ethhdr *eth = data;
    if (data + sizeof(struct ethhdr) > data_end)
        return 0;

    if (bpf_ntohs(eth->h_proto) != ETH_P_IP)
        return 0;

    struct iphdr *iph = data + sizeof(struct ethhdr);
    if (data + sizeof(struct ethhdr) + sizeof(struct iphdr) > data_end)
        return 0;

    __u16 frag_off = bpf_ntohs(iph->frag_off);
    return ((frag_off & IP_MF) || (frag_off & IP_FRAG_MASK)) ? 1 : 0;
}

static __always_inline unsigned short is_bpfdoor_magic(struct xdp_md *ctx) {

    void *data = (void *)(long)ctx->data;
    void *data_end = (void *)(long)ctx->data_end;

    if (data + sizeof(struct ethhdr) + sizeof(struct iphdr) +
        sizeof(struct udphdr) + 2 > data_end)
        return 0;

    struct ethhdr *eth = data;
    if (bpf_ntohs(eth->h_proto) != ETH_P_IP)
        return 0;

    struct iphdr *iph = data + sizeof(struct ethhdr);
    if (iph->protocol != IPPROTO_UDP)
        return 0;

    __u16 *magic = data + sizeof(struct ethhdr) + sizeof(struct iphdr) + sizeof(struct udphdr);

    return (bpf_ntohs(*magic) == BPFDOOR_MAGIC);
}