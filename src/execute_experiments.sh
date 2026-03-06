#!/bin/bash

# --- Configuración de rutas (Ajusta si tus carpetas se llaman distinto) ---
CUR_DIR=$(pwd)
MODULE_DIR="$CUR_DIR/module"
XDP_DIR="$CUR_DIR/xdp"
READER_BIN="./parser"

# Colores para feedback
GREEN='\033[0;32m'
RED='\033[0;31m'
BLUE='\033[0;34m'
NC='\033[0m'

# --- FUNCIÓN DE LIMPIEZA (Se ejecuta al hacer Control+C) ---
function cleanup {
    echo -e "\n${RED} [!] Señal de parada detectada. Limpiando sistema...${NC}"
    
    # 1. Matar el proceso del lector CSV si está corriendo
    sudo pkill -f $READER_BIN 2>/dev/null

    # 2. Descargar XDP y limpiar /sys/fs/bpf/
    # Usamos tu script descargar.sh que ya tiene la lógica de detach y rm
    if [ -f "$XDP_DIR/unload.sh" ]; then
        echo -e "${BLUE} [*] Ejecutando unload.sh para XDP...${NC}"
        cd "$XDP_DIR" && sudo ./unload.sh
    else
        echo -e "${RED} [!] No se encontró unload.sh, intentando limpieza manual...${NC}"
        sudo bpftool net detach xdp dev lo 2>/dev/null
        sudo rm -f /sys/fs/bpf/my_xdp_prog /sys/fs/bpf/my_ringbuf 2>/dev/null
    fi

    # 3. Descargar el módulo del kernel
    if lsmod | grep -q "topdown_module"; then
        echo -e "${BLUE} [*] Descargando módulo del kernel (rmmod)...${NC}"
        sudo rmmod topdown_module
    fi

    echo -e "${GREEN} [V] Limpieza completada. Sistema restaurado.${NC}"
    exit 0
}

# Registrar la trampa para Control+C (SIGINT)
trap cleanup SIGINT

# --- FLUJO PRINCIPAL ---

echo -e "${BLUE}--- Fase 1: Compilación ---${NC}"

# Compilar módulo
echo "Compilando módulo en $MODULE_DIR..."
cd "$MODULE_DIR" && make > /dev/null
if [ $? -ne 0 ]; then echo "Error en make del módulo"; exit 1; fi

# Compilar lector
echo "Compilando lector CSV..."
cd "$CUR_DIR"
gcc -o parser parser.c -lbpf
if [ $? -ne 0 ]; then echo "Error al compilar parser.c"; exit 1; fi

echo -e "${BLUE}--- Fase 2: Instalación ---${NC}"

# Cargar módulo con los eventos deseados (Ejemplo Alder Lake)
echo "Insertando módulo topdown_module.ko..."
sudo insmod "$MODULE_DIR/topdown_module.ko" \
    events_p=0x00c0,0x003c,0x0400,0x01c2 \
    events_e=0x00c0,0x003c,0x0400,0x00c2 \
    event_names="INST,CYC,SLOTS,UOPS"

if [ $? -ne 0 ]; then echo "Error al insertar módulo"; exit 1; fi

# Cargar programa XDP
echo "Ejecutando load.sh..."
cd "$XDP_DIR" && sudo ./load.sh
if [ $? -ne 0 ]; then 
    echo "Error en load.sh"
    cleanup # Si falla la carga del XDP, limpiamos el módulo insertado
fi

echo -e "${GREEN}--- Fase 3: Ejecución ---${NC}"
echo -e "${GREEN}Capturando datos en perf_results.csv...${NC}"
echo -e "${BLUE}Presiona Control+C para detener y descargar todo.${NC}"


cd "$CUR_DIR"
sudo $READER_BIN