import os
import re
import subprocess
import signal
import sys
import time
import atexit

# Configuración de rutas
MODULE_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), 'module'))
MODULE_PATH = os.path.join(MODULE_DIR, 'topdown_module.ko')
XDP_OBJ_PATH = './xdp/xdp-drop.o'
BPF_PROG_PATH = '/sys/fs/bpf/my_xdp_prog'
DEV = 'lo'

EVENTS_P = '0x00c0,0x01c5,0x019c,0x04a4'

# E-cores (CPU 8-15): 
# 0x7300: topdown-retiring
# 0x7200: topdown-bad-spec
# 0x7100: topdown-fe-bound
# 0x7400: topdown-be-bound
EVENTS_E = '0x7300,0x7200,0x7100,0x7400'

EVENT_NAMES = 'RETIRING,BAD_SPEC,FE_BOUND,BE_BOUND'


perf_proc = None
perf_data_file = 'perf.data'
csv_file = 'perf_trace.csv'
MODULE_LOADED = False
XDP_LOADED = False

# --- FUNCIÓN RUN CORREGIDA ---
def run(cmd, check=True, capture_output=False, text=True):
    print(f'Running: {cmd}')
    # Pasamos los argumentos correctamente a la función real de subprocess
    result = subprocess.run(cmd, shell=True, check=check, capture_output=capture_output, text=text)
    return result

def build_module():
    print(f'Compiling kernel module in {MODULE_DIR}...')
    run(f'make -C {MODULE_DIR}')

def load_module(events_p, events_e, event_names):
    global MODULE_LOADED
    # Usamos basename para el rmmod posterior
    cmd = (
        f'sudo insmod {MODULE_PATH} '
        f'events_p={events_p} '
        f'events_e={events_e} '
        f'event_names="{event_names}"'
    )
    run(cmd)
    MODULE_LOADED = True

def unload_module():
    global MODULE_LOADED
    if MODULE_LOADED:
        module_name = os.path.basename(MODULE_PATH).replace('.ko', '')
        run(f'sudo rmmod {module_name}', check=False)
        MODULE_LOADED = False

def load_xdp():
    global XDP_LOADED
    run(f'sudo bpftool prog load {XDP_OBJ_PATH} {BPF_PROG_PATH}')
    run(f'sudo bpftool net attach xdp pinned {BPF_PROG_PATH} dev {DEV}')
    XDP_LOADED = True

def unload_xdp():
    global XDP_LOADED
    if XDP_LOADED:
        run(f'sudo bpftool net detach xdp dev {DEV}', check=False)
        run(f'sudo rm {BPF_PROG_PATH}', check=False)
        XDP_LOADED = False

def generate_csv():
    if not os.path.exists(perf_data_file):
        print(f"No {perf_data_file} found.")
        return

    print('Generating CSV from perf.data...')
    script_out = run(f'sudo perf script -i {perf_data_file}', capture_output=True, text=True)
    
    data_re = re.compile(r'(\w+)=(\d+)')

    with open(csv_file, 'w') as f:
        f.write('timestamp,cpu,n1,v1,n2,v2,n3,v3,n4,v4\n')
        
        for line in script_out.stdout.splitlines():
            if 'pmu_sample:' not in line:
                continue
            
            parts = line.split()
            # En la mayoría de versiones de perf, el timestamp es la columna 4 (índice 3)
            try:
                timestamp = parts[3].replace(':', '')
                matches = data_re.findall(line)
                
                if len(matches) >= 5: # CPU + 4 eventos
                    cpu_id = matches[0][1]
                    # Construimos la línea: ts, cpu, name1, val1...
                    row = [timestamp, cpu_id]
                    for m in matches[1:5]:
                        row.extend([m[0], m[1]])
                    f.write(','.join(row) + '\n')
            except (IndexError, ValueError):
                continue

    print(f'CSV written to {csv_file}')

def cleanup(signum=None, frame=None):
    print('\nCleaning up...')
    global perf_proc
    if perf_proc and perf_proc.poll() is None:
        print('Stopping perf record...')
        # Perf necesita SIGINT para cerrar el archivo .data correctamente
        perf_proc.send_signal(signal.SIGINT)
        perf_proc.wait()
    
    unload_xdp()
    time.sleep(0.5)
    unload_module()
    
    generate_csv()
    sys.exit(0)

def main():
    # Registrar señales
    signal.signal(signal.SIGINT, cleanup)
    signal.signal(signal.SIGTERM, cleanup)
    
    build_module()
    
    print(f'Profiling with Names: {EVENT_NAMES}')
    load_module(EVENTS_P, EVENTS_E, EVENT_NAMES)
    load_xdp()
    
    print('XDP loaded. Starting perf record... Press Ctrl+C to stop.')
    perf_cmd = f'sudo perf record -a -e hybrid_pmu:pmu_sample -o {perf_data_file}'
    
    global perf_proc
    perf_proc = subprocess.Popen(perf_cmd, shell=True)
    
    try:
        while True:
            time.sleep(1)
    except KeyboardInterrupt:
        pass # cleanup se llama vía signal/atexit

if __name__ == '__main__':
    main()