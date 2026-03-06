#include <linux/bpf.h>
#include <bpf/bpf_helpers.h>


struct prof_data {
    __u64 ctr1;
    __u64 ctr2;
    __u64 ctr3;
    __u64 ctr4;
};


extern void bpf_start_profiling(void) __ksym;
extern void bpf_stop_profiling(struct prof_data *res) __ksym;

SEC("xdp")
int xdp_profile_prog(struct xdp_md *ctx) {
    struct prof_data result = {0};

    bpf_start_profiling();

    bpf_stop_profiling(&result);


    return XDP_DROP;
}

char _license[] SEC("license") = "GPL";