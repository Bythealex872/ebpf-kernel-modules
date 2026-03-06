import re
import csv
from collections import defaultdict
import os

input_file = 'perf_trace.csv'
output_file = 'perf_trace_wide.csv'

# Parse perf script output lines
cpu_event_data = defaultdict(list)
event_names = []

with open(input_file) as f:
    lines = f.readlines()

# Find the first data line and extract event names
for line in lines:
    if 'pmu_sample:' in line:
        # Example: ... pmu_sample: CPU=10 INST=141 CYC=303 SLOTS=0 UOPS=198
        event_part = line.split('pmu_sample:')[1]
        matches = re.findall(r'(\w+)=', event_part)
        if 'CPU' in matches:
            event_names = [e for e in matches if e != 'CPU']
        break

# Parse all lines and collect per-CPU data
for line in lines:
    if 'pmu_sample:' not in line:
        continue
    event_part = line.split('pmu_sample:')[1]
    data = dict(re.findall(r'(\w+)=([\w\d]+)', event_part))
    cpu = data.pop('CPU', None)
    if cpu is not None:
        row = {'CPU': cpu}
        for e in event_names:
            row[e] = data.get(e, '')
        cpu_event_data[cpu].append(row)

# Write wide CSV: one row per sample, columns: CPU, event1, event2, ...
with open(output_file, 'w', newline='') as f:
    writer = csv.writer(f)
    writer.writerow(['CPU'] + event_names)
    for cpu, samples in cpu_event_data.items():
        for row in samples:
            writer.writerow([row['CPU']] + [row[e] for e in event_names])

print(f'CSV written to {output_file}')

