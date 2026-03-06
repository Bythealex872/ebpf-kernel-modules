#undef TRACE_SYSTEM
#define TRACE_SYSTEM hybrid_pmu

#if !defined(_PMU_TRACE_H) || defined(TRACE_HEADER_MULTI_READ)
#define _PMU_TRACE_H

#include <linux/tracepoint.h>

TRACE_EVENT(pmu_sample,
    TP_PROTO(u32 cpu_id, 
             const char *n1, u64 v1, 
             const char *n2, u64 v2, 
             const char *n3, u64 v3, 
             const char *n4, u64 v4),
    TP_ARGS(cpu_id, n1, v1, n2, v2, n3, v3, n4, v4),
    TP_STRUCT__entry(
        __field(u32, cpu_id)
        __array(char, n1, 32)
        __field(u64, v1)
        __array(char, n2, 32)
        __field(u64, v2)
        __array(char, n3, 32)
        __field(u64, v3)
        __array(char, n4, 32)
        __field(u64, v4)
    ),
    TP_fast_assign(
        __entry->cpu_id = cpu_id;
        strscpy(__entry->n1, n1, 32);
        __entry->v1 = v1;
        strscpy(__entry->n2, n2, 32);
        __entry->v2 = v2;
        strscpy(__entry->n3, n3, 32);
        __entry->v3 = v3;
        strscpy(__entry->n4, n4, 32);
        __entry->v4 = v4;
    ),
    TP_printk("CPU=%u %s=%llu %s=%llu %s=%llu %s=%llu",
              __entry->cpu_id, 
              __entry->n1, __entry->v1, 
              __entry->n2, __entry->v2, 
              __entry->n3, __entry->v3, 
              __entry->n4, __entry->v4)
);

#endif /* _PMU_TRACE_H */

#undef TRACE_INCLUDE_PATH
#define TRACE_INCLUDE_PATH .
#define TRACE_INCLUDE_FILE pmu_trace
#include <trace/define_trace.h>