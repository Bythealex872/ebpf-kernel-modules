import socket
import argparse
import time
import sys
import struct

IP_DESTINO = "127.0.0.1"
PUERTO = 8080
CLAVE_XOR = 0xAA

def generar_mensaje(tamano):
    """Genera un string del tamaño exacto en bytes."""
    base = "MENSAJE_SECRETO_XDP_"
    repeticiones = (tamano // len(base)) + 1
    return (base * repeticiones)[:tamano]

def simular_encriptacion_xor(texto):
    """Simula encriptación aplicando XOR a cada byte (Algoritmo antiguo)."""
    return bytes([b ^ CLAVE_XOR for b in texto.encode('utf-8')])

# --- COMIENZO IMPLEMENTACIÓN CHACHA20 EN PYTHON PURO ---
def rotl32(v, c):
    """Rotación circular a la izquierda para enteros de 32 bits."""
    return ((v << c) & 0xffffffff) | (v >> (32 - c))

def quarter_round(x, a, b, c, d):
    """Operación ARX principal de ChaCha20."""
    x[a] = (x[a] + x[b]) & 0xffffffff; x[d] ^= x[a]; x[d] = rotl32(x[d], 16)
    x[c] = (x[c] + x[d]) & 0xffffffff; x[b] ^= x[c]; x[b] = rotl32(x[b], 12)
    x[a] = (x[a] + x[b]) & 0xffffffff; x[d] ^= x[a]; x[d] = rotl32(x[d], 8)
    x[c] = (x[c] + x[d]) & 0xffffffff; x[b] ^= x[c]; x[b] = rotl32(x[b], 7)

def simular_encriptacion_chacha20(texto):
    """Encripta usando ChaCha20 con el mismo estado exacto del código XDP."""
    data = texto.encode('utf-8')
    out = bytearray()
    
    # Estado inicial: ¡Debe ser idéntico a uint32_t state[16] de tu código C!
    estado_base = [
        0x61707865, 0x3320646e, 0x79622d32, 0x6b206574, # Constantes
        0x03020100, 0x07060504, 0x0b0a0908, 0x0f0e0d0c, # Key
        0x13121110, 0x17161514, 0x1b1a1918, 0x1f1e1d1c, # Key
        1,                                              # Contador (arranca en 1)
        0x00000000, 0x4a000000, 0x00000000              # Nonce
    ]
    
    # Procesar bloque a bloque (64 bytes)
    for i in range(0, len(data), 64):
        state = list(estado_base)
        ws = list(state) # Working state
        
        # 20 rondas (10 iteraciones de columnas y diagonales)
        for _ in range(10):
            quarter_round(ws, 0, 4, 8, 12)
            quarter_round(ws, 1, 5, 9, 13)
            quarter_round(ws, 2, 6, 10, 14)
            quarter_round(ws, 3, 7, 11, 15)
            quarter_round(ws, 0, 5, 10, 15)
            quarter_round(ws, 1, 6, 11, 12)
            quarter_round(ws, 2, 7, 8, 13)
            quarter_round(ws, 3, 4, 9, 14)
        
        # Sumar estado de trabajo al estado inicial
        for j in range(16):
            state[j] = (state[j] + ws[j]) & 0xffffffff
            
        # Empaquetar a bytes (Little Endian, como en x86)
        keystream = struct.pack('<16I', *state)
        
        # XOR con el payload real
        chunk = data[i:i+64]
        for j, b in enumerate(chunk):
            out.append(b ^ keystream[j])
            
        # Incrementar contador para el siguiente bloque (Paso crucial)
        estado_base[12] += 1
        
    return bytes(out)
# --- FIN IMPLEMENTACIÓN CHACHA20 ---

def main():
    # 1. Configurar los argumentos de línea de comandos
    parser = argparse.ArgumentParser(description="Emisor UDP continuo para pruebas XDP.")
    parser.add_argument("-s", "--size", type=int, default=1000, 
                        help="Tamaño del payload en bytes (default: 1000)")
    parser.add_argument("-a", "--algo", choices=["xor", "chacha20"], default="chacha20",
                        help="Algoritmo de encriptado a usar (default: chacha20)")
    
    args = parser.parse_args()

    # 2. Generar y encriptar el payload UNA sola vez para máxima velocidad
    mensaje_original = generar_mensaje(args.size)
    
    print("Preparando el payload (esto puede tardar un segundo si el tamaño es muy grande)...")
    if args.algo == "xor":
        payload_encriptado = simular_encriptacion_xor(mensaje_original)
    else:
        payload_encriptado = simular_encriptacion_chacha20(mensaje_original)

    # 3. Preparar el socket
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)

    print(f"\nIniciando envío continuo a {IP_DESTINO}:{PUERTO}")
    print(f"-> Algoritmo: {args.algo.upper()}")
    print(f"-> Tamaño del payload: {args.size} bytes")
    print("-> Presiona Ctrl+C para detener el envío...")
    print("-" * 40)

    paquetes_enviados = 0
    inicio = time.time()

    # 4. Bucle infinito hasta Ctrl+C
    try:
        while True:
            sock.sendto(payload_encriptado, (IP_DESTINO, PUERTO))
            paquetes_enviados += 1
            
    except KeyboardInterrupt:
        print("\n[!] Envío detenido por el usuario.")
        
    finally:
        fin = time.time()
        tiempo_total = fin - inicio
        pps = paquetes_enviados / tiempo_total if tiempo_total > 0 else 0
        mbps = (pps * args.size * 8) / 1_000_000 

        print("-" * 40)
        print("📊 ESTADÍSTICAS DE LA PRUEBA:")
        print(f" - Algoritmo:         {args.algo.upper()}")
        print(f" - Paquetes enviados: {paquetes_enviados:,}")
        print(f" - Tiempo total:      {tiempo_total:.4f} segundos")
        print(f" - Tasa de envío:     {pps:,.2f} paquetes/segundo (pps)")
        print(f" - Ancho de banda:    {mbps:,.2f} Mbps (solo payload)")
        print("-" * 40)
        
        sock.close()
        sys.exit(0)

if __name__ == "__main__":
    main()