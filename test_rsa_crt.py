"""
Practica 07 - Programa de prueba (punto 1.4)

Simula el flujo completo:
  - Estudiante A: genera llaves, firma un mensaje, comparte la llave
    publica, el mensaje y la firma.
  - Estudiante B: usa la llave publica + el mensaje + la firma para
    verificar. Tambien se prueba que una manipulacion del mensaje
    invalide la firma.
"""

from rsa_crt import generar_claves_rsa_crt, firmar, verificar


def main():
    print("=" * 60)
    print(" Practica 07: Firma RSA schoolbook con CRT ")
    print("=" * 60)

    # --- 1) Generar las llaves del estudiante A ---
    print("\n[1] Generando par de llaves RSA (n = 1024 bits)...")
    priv, pub = generar_claves_rsa_crt(
        bits_modulo=1024,
        archivo_privada="privada.txt",
        archivo_publica="publica.txt",
    )
    print(f"    n tiene {priv['n'].bit_length()} bits")
    print(f"    p tiene {priv['p'].bit_length()} bits")
    print(f"    q tiene {priv['q'].bit_length()} bits")
    print(f"    e = {priv['e']}")
    print("    Llave privada -> privada.txt (base64)")
    print("    Llave publica -> publica.txt (base64)")

    # --- 2) Crear un mensaje y firmarlo ---
    mensaje = "Hola, soy el estudiante A y esta es mi firma digital."
    with open("mensaje.txt", "w", encoding="utf-8") as f:
        f.write(mensaje)

    print("\n[2] Firmando mensaje.txt ...")
    firma_b64 = firmar("mensaje.txt", "privada.txt")
    print("    Firma (base64):")
    print("    " + firma_b64)

    # Guardamos la firma a archivo para simular el envio
    with open("firma.txt", "w", encoding="ascii") as f:
        f.write(firma_b64)

    # --- 3) Estudiante B verifica ---
    print("\n[3] Verificando firma con la llave publica...")
    with open("firma.txt", "r", encoding="ascii") as f:
        firma_recibida = f.read().strip()

    ok = verificar("mensaje.txt", "publica.txt", firma_recibida)
    print(f"    Resultado: {'VALIDA' if ok else 'INVALIDA'}")

    # --- 4) Prueba negativa: mensaje alterado ---
    print("\n[4] Prueba negativa: alteramos el mensaje y re-verificamos...")
    with open("mensaje_alterado.txt", "w", encoding="utf-8") as f:
        f.write(mensaje + " (alterado)")

    ok2 = verificar("mensaje_alterado.txt", "publica.txt", firma_recibida)
    print(f"    Resultado: {'VALIDA' if ok2 else 'INVALIDA (correcto)'}")

    print("\nListo.")


if __name__ == "__main__":
    main()
