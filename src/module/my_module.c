#include <asm/msr.h>
#include <asm/perf_event.h>
#include <linux/init.h>
#include <linux/module.h>
#include <linux/kernel.h>
#include <linux/bpf.h>
#include <linux/btf.h>
#include <linux/btf_ids.h>
#include <linux/perf_event.h>
#include <linux/rcupdate.h>
#include <linux/cpumask.h>
#include <linux/percpu.h>
#include <linux/slab.h>
#include <linux/string.h>

/* --- INFRAESTRUCTURA DE TRACEPOINTS --- */
#define CREATE_TRACE_POINTS
#include "pmu_trace.h"

#define MAX_PROF_EVENTS 4
#define MAX_NAME_LEN 32

struct prof_data {
    u64 ctr1;
    u64 ctr2;
    u64 ctr3;
    u64 ctr4;
};

/* ===== Module parameters ===== */

static char *events_p = NULL;
static char *events_e = NULL;
static char *event_names = NULL;

module_param(events_p, charp, 0444);
module_param(events_e, charp, 0444);
module_param(event_names, charp, 0444);

MODULE_PARM_DESC(events_p, "Comma separated RAW events for P-cores");
MODULE_PARM_DESC(events_e, "Comma separated RAW events for E-cores");
MODULE_PARM_DESC(event_names, "Comma separated names for the events");

/* ===== Hybrid detection & Config ===== */

#define PMU_TYPE_CORE 4
#define PMU_TYPE_ATOM 10

struct prof_config {
    u32 raw_p[MAX_PROF_EVENTS];
    u32 raw_e[MAX_PROF_EVENTS];
    char names[MAX_PROF_EVENTS][MAX_NAME_LEN];
    u32 num_events;
};

static struct prof_config g_cfg;

DEFINE_PER_CPU(unsigned char, my_core_type);
DEFINE_PER_CPU(u64, stored_msr_value);
DEFINE_PER_CPU(struct perf_event *, prof_events[MAX_PROF_EVENTS]);

static unsigned char get_intel_hybrid_core_type(void)
{
    unsigned int eax, ebx, ecx, edx;
    if (cpuid_eax(0x00) < 0x1a)
        return 0;

    cpuid_count(0x1a, 0, &eax, &ebx, &ecx, &edx);
    return (unsigned char)((eax >> 24) & 0xFF);
}

static void read_core_type_on_cpu(void *info)
{
    per_cpu(my_core_type, smp_processor_id()) =
        get_intel_hybrid_core_type();
}

/* ===== Parsing helpers ===== */

static int parse_event_list(char *input, u32 *dst)
{
    char *str, *token;
    int i = 0;

    if (!input) return -EINVAL;

    str = kstrdup(input, GFP_KERNEL);
    if (!str) return -ENOMEM;

    while ((token = strsep(&str, ",")) && i < MAX_PROF_EVENTS) {
        if (kstrtou32(token, 0, &dst[i])) break;
        i++;
    }

    kfree(str);
    return i;
}

static int parse_name_list(char *input, char dst[MAX_PROF_EVENTS][MAX_NAME_LEN])
{
    char *str, *token;
    int i = 0;

    if (!input) return 0;

    str = kstrdup(input, GFP_KERNEL);
    if (!str) return -ENOMEM;

    while ((token = strsep(&str, ",")) && i < MAX_PROF_EVENTS) {
        strscpy(dst[i], token, MAX_NAME_LEN);
        i++;
    }

    kfree(str);
    return i;
}

static int parse_events(void)
{
    int n_p, n_e, n_names;

    n_p = parse_event_list(events_p, g_cfg.raw_p);
    n_e = parse_event_list(events_e, g_cfg.raw_e);
    n_names = parse_name_list(event_names, g_cfg.names);

    if (n_p <= 0 || n_e <= 0 || n_p != n_e)
        return -EINVAL;

    g_cfg.num_events = n_p;

    /* Rellenar nombres por defecto si faltan */
    for (int i = n_names; i < MAX_PROF_EVENTS; i++) {
        snprintf(g_cfg.names[i], MAX_NAME_LEN, "event_%d", i);
    }

    return 0;
}

/* ===== Counter init ===== */

#define INIT_CUSTOM_ATTR(_attr, _pmu_type, _config) do {    \
    memset(&_attr, 0, sizeof(_attr));                       \
    (_attr).type = (_pmu_type);                             \
    (_attr).config = (_config);                             \
    (_attr).size = sizeof(_attr);                           \
    (_attr).pinned = 1;                                     \
    (_attr).disabled = 0;                                   \
} while (0)

static int init_all_cores_counters(void)
{
    int cpu, i;
    struct perf_event_attr attr;
    unsigned int pmu_type;
    u32 raw;

    on_each_cpu(read_core_type_on_cpu, NULL, 1);

    for_each_online_cpu(cpu) {
        unsigned char ctype = per_cpu(my_core_type, cpu);
        pmu_type = (ctype == 0x20) ? PMU_TYPE_ATOM : PMU_TYPE_CORE;

        for (i = 0; i < g_cfg.num_events; i++) {
            raw = (ctype == 0x20) ? g_cfg.raw_e[i] : g_cfg.raw_p[i];

            INIT_CUSTOM_ATTR(attr, pmu_type, raw);

            struct perf_event *evt = perf_event_create_kernel_counter(
                &attr, cpu, NULL, NULL, NULL);

            if (IS_ERR(evt)) {
                pr_err("Failed to create event %s (0x%x) on CPU %d\n", 
                       g_cfg.names[i], raw, cpu);
                per_cpu(prof_events[i], cpu) = NULL;
                continue;
            }

            per_cpu(prof_events[i], cpu) = evt;
        }
    }

    return 0;
}

/* ===== Cleanup ===== */

static void cleanup_all_cores_counters(void)
{
    int cpu, i;
    for_each_possible_cpu(cpu) {
        for (i = 0; i < g_cfg.num_events; i++) {
            struct perf_event *evt = per_cpu(prof_events[i], cpu);
            if (evt && !IS_ERR(evt)) {
                perf_event_release_kernel(evt);
                per_cpu(prof_events[i], cpu) = NULL;
            }
        }
    }
    synchronize_rcu();
}

/* ===== MSR hooks ===== */
extern u64 pmc_start_prof(int idx1, int idx2, int idx3, int idx4);
extern u64 pmc_stop_prof(u64 orig_msr, int idx1, int idx2, int idx3, int idx4, struct prof_data *res);

/* ===== BPF KFUNCS ===== */

__bpf_kfunc_start_defs();

__bpf_kfunc void bpf_start_profiling(void)
{
    int i, idx[MAX_PROF_EVENTS] = {0};
    u64 msr;

    for (i = 0; i < g_cfg.num_events; i++) {
        struct perf_event *evt = this_cpu_read(prof_events[i]);
        if (!evt) return;
        idx[i] = evt->hw.idx;
    }

    msr = pmc_start_prof(idx[0], idx[1], idx[2], idx[3]);
    this_cpu_write(stored_msr_value, msr);
}

__bpf_kfunc void bpf_stop_profiling(struct prof_data *res)
{
    int i, idx[MAX_PROF_EVENTS] = {0};
    u64 msr = this_cpu_read(stored_msr_value);
    struct prof_data tmp = {0};

    if (!res) return;

    for (i = 0; i < g_cfg.num_events; i++) {
        struct perf_event *evt = this_cpu_read(prof_events[i]);
        if (!evt) return;
        idx[i] = evt->hw.idx;
    }

    pmc_stop_prof(msr, idx[0], idx[1], idx[2], idx[3], &tmp);

    /* --- ENVÍO DE DATOS VÍA TRACEPOINT --- */
     trace_pmu_sample(smp_processor_id(), 
                     g_cfg.names[0], tmp.ctr1, 
                     g_cfg.names[1], tmp.ctr2, 
                     g_cfg.names[2], tmp.ctr3, 
                     g_cfg.names[3], tmp.ctr4);

    /* Mantenemos el pr_info original */
    pr_info("CPU %d | %s: %llu | %s: %llu | %s: %llu | %s: %llu\n",
            smp_processor_id(),
            g_cfg.names[0], tmp.ctr1,
            g_cfg.names[1], tmp.ctr2,
            g_cfg.names[2], tmp.ctr3,
            g_cfg.names[3], tmp.ctr4);

    *res = tmp;
}

__bpf_kfunc_end_defs();

/* ===== BTF registration ===== */

BTF_KFUNCS_START(bpf_kfunc_ids_set)
BTF_ID_FLAGS(func, bpf_start_profiling)
BTF_ID_FLAGS(func, bpf_stop_profiling)
BTF_KFUNCS_END(bpf_kfunc_ids_set)

static const struct btf_kfunc_id_set kfunc_set = {
    .owner = THIS_MODULE,
    .set = &bpf_kfunc_ids_set,
};

/* ===== Module init/exit ===== */

static int __init profiler_init(void)
{
    int ret = parse_events();
    if (ret) {
        pr_err("Invalid event/name configuration\n");
        return ret;
    }

    ret = init_all_cores_counters();
    if (ret) return ret;

    ret = register_btf_kfunc_id_set(BPF_PROG_TYPE_XDP, &kfunc_set);
    if (ret) {
        pr_err("Failed to register kfuncs\n");
        cleanup_all_cores_counters();
        return ret;
    }

    pr_info("Hybrid profiler loaded with %d events\n", g_cfg.num_events);
    return 0;
}

static void __exit profiler_exit(void)
{
    cleanup_all_cores_counters();
    pr_info("Hybrid profiler unloaded\n");
}

module_init(profiler_init);
module_exit(profiler_exit);

MODULE_LICENSE("GPL");
MODULE_AUTHOR("Your Name");
MODULE_DESCRIPTION("Generic Hybrid PMU Profiler for XDP with Event Names");
MODULE_VERSION("2.1");