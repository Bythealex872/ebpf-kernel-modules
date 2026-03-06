# receptor.py
import socket

IP = "0.0.0.0"
PUERTO = 8080

sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
sock.bind((IP, PUERTO))

print(f"Escuchando en UDP {IP}:{PUERTO}...")

while True:
    datos, direccion = sock.recvfrom(1024)
    try:
        texto_plano = datos.decode('utf-8')
        print(f"[{direccion}] Paquete recibido y DESENCRIPTADO: {texto_plano}")
    except UnicodeDecodeError:
        print(f"[{direccion}] Paquete recibido ENCRIPTADO (basura): {datos}")