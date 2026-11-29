"""
test_manual.py — Remplace netcat pour tester le serveur manuellement
Usage : python test_manual.py [--host 127.0.0.1] [--port 9000]

Tape des commandes comme dans netcat, le serveur répond en direct.
Exemples de commandes à tester :
  HELLO agent1 PC-LAB 550e8400-e29b-41d4-a716-446655440000
  REPORT agent1 1700000000 25.5 2048
  BYE agent1
  HELLO                              ← message mal formé
  REPORT agent1 1700000000 150 2048  ← cpu hors plage
  FOOBAR                             ← commande inconnue
"""

import socket
import threading
import argparse
import sys


def listen(sock):
    """Thread qui affiche les réponses du serveur en temps réel."""
    try:
        buf = b""
        while True:
            data = sock.recv(1024)
            if not data:
                print("\n[Serveur déconnecté]")
                break
            buf += data
            while b"\n" in buf:
                line, buf = buf.split(b"\n", 1)
                print(f"  ← Serveur : {line.decode().strip()}")
    except Exception:
        pass


def main():
    parser = argparse.ArgumentParser(description="Test manuel du serveur (remplace netcat)")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", default=9000, type=int)
    args = parser.parse_args()

    print(f"Connexion à {args.host}:{args.port} ...")
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.connect((args.host, args.port))
    except ConnectionRefusedError:
        print("ERREUR : Connexion refusée. Le serveur est-il lancé ?")
        sys.exit(1)

    print("Connecté ! Tape tes commandes ci-dessous (Ctrl+C pour quitter).\n")
    print("Exemples :")
    print("  HELLO agent1 PC-LAB 550e8400-e29b-41d4-a716-446655440000")
    print("  REPORT agent1 1700000000 25.5 2048")
    print("  BYE agent1")
    print("  HELLO            ← mal formé")
    print("  REPORT agent1 1700000000 150 2048  ← cpu invalide")
    print("  FOOBAR           ← commande inconnue\n")

    # Thread de lecture des réponses
    t = threading.Thread(target=listen, args=(sock,), daemon=True)
    t.start()

    try:
        while True:
            try:
                line = input("  → Toi    : ")
            except EOFError:
                break
            if not line.strip():
                continue
            sock.sendall((line.strip() + "\n").encode())
    except KeyboardInterrupt:
        pass
    finally:
        print("\nFermeture de la connexion.")
        sock.close()


if __name__ == "__main__":
    main()