"""
Practica 07 - Selected Topics in Cryptography
Firma con RSA schoolbook y CRT
ESCOM - IPN

Implementa:
  1.1  generar_claves_rsa_crt()  -> genera el par de llaves (n=1024 bits)
  1.2  firmar(msg, privada)      -> firma SHA-256 + RSA con CRT
  1.3  verificar(msg, publica, s)-> verifica la firma recuperando h = s^e mod n

Se usa la libreria pycryptodome SOLO para:
  - getPrime (generacion de primos p, q)
  - numeros aleatorios internos de esa funcion
La aritmetica RSA (firma y verificacion) se implementa a mano.
"""

import base64
import hashlib
import json
from Crypto.Util.number import getPrime


# ---------- utilidades de almacenamiento ----------

def _guardar_b64(diccionario, ruta):
    """Serializa el diccionario a JSON (enteros como string) y lo guarda en base64."""
    raw = json.dumps({k: str(v) for k, v in diccionario.items()}).encode("utf-8")
    b64 = base64.b64encode(raw).decode("ascii")
    with open(ruta, "w", encoding="ascii") as f:
        f.write(b64)


def _cargar_b64(ruta):
    """Lee el archivo base64 y reconstruye el diccionario con enteros de Python."""
    with open(ruta, "r", encoding="ascii") as f:
        b64 = f.read().strip()
    raw = base64.b64decode(b64)
    d = json.loads(raw.decode("utf-8"))
    return {k: int(v) for k, v in d.items()}


# ---------- 1.1  Generacion de claves ----------

def generar_claves_rsa_crt(bits_modulo=1024,
                           e=65537,
                           archivo_privada="privada.txt",
                           archivo_publica="publica.txt"):
    """
    Genera un par de llaves RSA con los parametros necesarios para CRT.

    Si n debe tener 1024 bits, entonces p y q deben tener 512 bits cada uno
    (p.bit_length() + q.bit_length() == 1024).

    La llave privada guarda:  n, e, d, p, q, dp, dq, qinv
    La llave publica guarda:  n, e
    Ambas se almacenan codificadas en base64 en archivos de texto distintos.
    """
    bits_primo = bits_modulo // 2

    while True:
        p = getPrime(bits_primo)
        q = getPrime(bits_primo)
        if p == q:
            continue
        n = p * q
        if n.bit_length() != bits_modulo:
            continue
        phi = (p - 1) * (q - 1)
        try:
            d = pow(e, -1, phi)   # inverso multiplicativo de e mod phi
            break
        except ValueError:
            # e y phi no son coprimos, reintentar
            continue

    # Parametros auxiliares para CRT
    dp = d % (p - 1)
    dq = d % (q - 1)
    qinv = pow(q, -1, p)

    privada = {"n": n, "e": e, "d": d,
               "p": p, "q": q,
               "dp": dp, "dq": dq, "qinv": qinv}
    publica = {"n": n, "e": e}

    _guardar_b64(privada, archivo_privada)
    _guardar_b64(publica, archivo_publica)
    return privada, publica


# ---------- 1.2  Firma ----------

def firmar(archivo_mensaje, archivo_privada):
    """
    Firma el contenido de 'archivo_mensaje' usando SHA-256 + RSA con CRT.

    Pasos:
      1) Leer M y calcular h = SHA-256(M) como entero.
      2) Cargar la llave privada (incluye p, q, dp, dq, qinv).
      3) Calcular:
            s1   = h^dp mod p
            s2   = h^dq mod q
            u    = qinv * (s1 - s2) mod p
            s    = (s2 + u*q) mod n
      4) Devolver s codificada en base64.
    """
    with open(archivo_mensaje, "rb") as f:
        M = f.read()
    h = int.from_bytes(hashlib.sha256(M).digest(), "big")

    priv = _cargar_b64(archivo_privada)
    n    = priv["n"]
    p    = priv["p"]
    q    = priv["q"]
    dp   = priv["dp"]
    dq   = priv["dq"]
    qinv = priv["qinv"]

    # Firma via Teorema Chino del Residuo (CRT)
    s1 = pow(h, dp, p)
    s2 = pow(h, dq, q)
    u  = (qinv * (s1 - s2)) % p
    s  = (s2 + u * q) % n

    num_bytes = (n.bit_length() + 7) // 8
    firma_bytes = s.to_bytes(num_bytes, "big")
    return base64.b64encode(firma_bytes).decode("ascii")


# ---------- 1.3  Verificacion ----------

def verificar(archivo_mensaje, archivo_publica, firma_b64):
    """
    Verifica la firma de 'archivo_mensaje' usando la llave publica.

    Pasos:
      1) Calcular h' = SHA-256(M).
      2) Cargar la llave publica (n, e).
      3) Decodificar s desde base64.
      4) Recuperar h = s^e mod n.
      5) Retornar True si h == h'.
    """
    with open(archivo_mensaje, "rb") as f:
        M = f.read()
    h_prima = int.from_bytes(hashlib.sha256(M).digest(), "big")

    pub = _cargar_b64(archivo_publica)
    n = pub["n"]
    e = pub["e"]

    s = int.from_bytes(base64.b64decode(firma_b64), "big")
    h_recuperada = pow(s, e, n)

    return h_recuperada == h_prima
