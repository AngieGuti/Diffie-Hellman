# Algoritmo Diffie-Hellman para establecer una llave compartida en un medio inseguro
from Crypto.Util.number import getPrime, getRandomRange
import sys
import json
import hashlib

def generate_params(file_name):
    # Genera un número primo grande (p) y un generador (g)
    # Usamos 1024 bits para que sea rápido en el laboratorio
    p = getPrime(1024)
    g = 2 
    params = {'p': p, 'g': g}
    with open(file_name, 'w') as f:
        json.dump(params, f)
    print(f"[*] Parámetros públicos DH (p, g) guardados en {file_name}")

def generate_keys(params_file, private_file, public_file):
    with open(params_file, 'r') as f:
        params = json.load(f)
    p = params['p']
    g = params['g']
    
    # Clave privada (a o b): Un número aleatorio
    private_key = getRandomRange(2, p-2)
    # Clave pública (A o B): g^privada mod p calculada con la función pow 
    public_key = pow(g, private_key, p)
    
    with open(private_file, 'w') as f:
        f.write(str(private_key))
    with open(public_file, 'w') as f:
        f.write(str(public_key))
    print(f"[*] Llaves generadas: Privada -> {private_file} | Pública -> {public_file}")

def derive_secret(params_file, private_file, peer_public_file, output_aes_key):
    with open(params_file, 'r') as f:
        params = json.load(f)
    p = params['p']
    
    with open(private_file, 'r') as f:
        private_key = int(f.read())
        
    with open(peer_public_file, 'r') as f:
        peer_public_key = int(f.read())
        
    # El secreto matemático compartido: (Pública_del_otro ^ Mi_privada) mod p
    shared_secret = pow(peer_public_key, private_key, p)
    
    # Hasheamos el número resultante para obtener exactamente 16 bytes (128 bits)
    # Esto lo hace 100% compatible con tu script AES.py
    aes_key = hashlib.sha256(str(shared_secret).encode()).digest()[:16]
    
    with open(output_aes_key, 'wb') as f:
        f.write(aes_key)
    print(f"[*] Secreto derivado y guardado como {output_aes_key} listo para AES")

if __name__ == "__main__":
    if len(sys.argv) < 2:
        print("Incerta lo siguiente: python3 DiffieHellman.py [params|keys|derive] <argumentos>")
        sys.exit(1)
        
    mode = sys.argv[1]
    
    if mode == "params":
        generate_params(sys.argv[2])
    elif mode == "keys":
        generate_keys(sys.argv[2], sys.argv[3], sys.argv[4])
    elif mode == "derive":
        derive_secret(sys.argv[2], sys.argv[3], sys.argv[4], sys.argv[5])
    else:
        print("Modo no reconocido.")