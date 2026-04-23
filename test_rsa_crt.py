"""
Practica 07 - Programa de prueba (punto 1.4)

Simula el flujo completo:
  - Estudiante A: genera llaves, firma un mensaje, comparte la llave
    publica, el mensaje y la firma.
  - Estudiante B: usa la llave publica + el mensaje + la firma para
    verificar. Tambien se prueba que una manipulacion del mensaje
    invalide la firma.
"""

import os
import sys
from rsa_crt import generar_claves_rsa_crt, firmar, verificar

def mostrar_menu():
    print("=" * 60)
    print(" Practica 07: Firma RSA schoolbook con CRT ")
    print("=" * 60)
    print("1. Generar nuevo par de llaves (1024 bits)")
    print("2. Firmar un archivo")
    print("3. Verificar la firma de un archivo")
    print("4. Salir")
    print("-" * 60)

def main():
    while True:
        mostrar_menu()
        opcion = input("Selecciona una opción: ")

        if opcion == "1":
            print("\n[1] Generando par de llaves RSA (n = 1024 bits)...")
            priv, pub = generar_claves_rsa_crt(
                bits_modulo=1024,
                archivo_privada="privada.txt",
                archivo_publica="publica.txt",
            )
            print(f"    n tiene {pub['n'].bit_length()} bits")
            print(f"    p tiene {priv['p'].bit_length()} bits")
            print(f"    q tiene {priv['q'].bit_length()} bits")
            print(f"    e = {pub['e']}")
            print("    Llaves generadas exitosamente.")
            print("    Llave privada -> privada.txt (base64)")
            print("    Llave publica -> publica.txt (base64)")

        elif opcion == "2":
            archivo = input("\nNombre del archivo a firmar: ")
            if not archivo.lower().endswith(".txt"):
                archivo += ".txt"
            if not os.path.exists(archivo):
                print(f"El archivo '{archivo}' no existe.")
                continue

            print(f"Firmando '{archivo}'...")
            try:
                firma_b64 = firmar(archivo, "privada.txt")
                nombre_base = os.path.splitext(archivo)[0]
                archivo_firma = f"{nombre_base}_firma.txt"
                with open(archivo_firma, "w", encoding="ascii") as f:
                    f.write(firma_b64)
                print(f"Firma generada y guardada en: {archivo_firma}")
                print(f"Firma (Base64):")
                print("   " + firma_b64)
            except FileNotFoundError:
                print(" Error: No se encontró 'privada.txt'. Primero genera las llaves (Opción 1).")

        elif opcion == "3":
            archivo = input("\nNombre del archivo verificar: ")
            archivo_firma = input("Nombre del archivo de firma: ")
            archivo_publica = input("Nombre del archivo de la llave publica: ")

            if not archivo.lower().endswith(".txt"): archivo += ".txt"
            if not archivo_firma.lower().endswith(".txt"): archivo_firma += ".txt"
            if not archivo_publica.lower().endswith(".txt"): archivo_publica += ".txt"
            
            if not os.path.exists(archivo):
                print(f" Error: El archivo '{archivo}' no existe.")
                continue
                
            if not os.path.exists(archivo_firma):
                print(f" Error: El archivo de firma '{archivo_firma}' no existe.")
                continue

            if not os.path.exists(archivo_publica):
                print(f" Error: El archivo de llave publica '{archivo_publica}' no existe.")
                continue
                
            try:
                with open(archivo_firma, "r", encoding="ascii") as f:
                    firma_recibida = f.read().strip()
                
                print(f"Verificando integridad de '{archivo}'...")
                
                ok = verificar(archivo, archivo_publica, firma_recibida)
                
                if ok:
                    print(" RESULTADO: Firma VÁLIDA.")
                else:
                    print(" RESULTADO: Firma INVÁLIDA. El contenido ha sido alterado.")
            
            except FileNotFoundError:
                print(" Error: No se encontró 'publica.txt'.")
            except Exception as e:
                print(f" Ocurrió un error inesperado: {e}")

        elif opcion == "4":
            print("Saliendo de la práctica...")
            break
        else:
            print(" Opción no válida. Intenta de nuevo.")

if __name__ == "__main__":
    main()