"""
client.py — Monitoring Réseau : Agent de collecte
Collecte CPU et RAM locaux puis envoie des REPORTs périodiques au serveur.
Extensions : UUID automatique, mode UDP optionnel.
"""

import socket
import threading
import time
import uuid
import argparse
import platform

# ─── Détection des métriques (bibliothèques standard uniquement) ───────────
try:
    import resource  # Unix seulement
    _HAS_RESOURCE = True
except ImportError:
    _HAS_RESOURCE = False

def get_cpu_pct():
    """
    Estimation du pourcentage CPU sur 0.5 seconde via /proc/stat (Linux).
    Retourne 0.0 si indisponible.
    """
    try:
        def _read():
            with open("/proc/stat") as f:
                line = f.readline()
            vals = list(map(int, line.split()[1:8]))
            idle = vals[3]
            total = sum(vals)
            return idle, total

        idle1, total1 = _read()
        time.sleep(0.5)
        idle2, total2 = _read()
        delta_total = total2 - total1
        delta_idle  = idle2  - idle1
        if delta_total == 0:
            return 0.0
        return round(100.0 * (1 - delta_idle / delta_total), 2)
    except Exception:
        # Fallback: pseudo-aléatoire pour démo sur Windows/Mac
        import random
        return round(random.uniform(5, 95), 2)

def get_ram_mb():
    """
    Retourne la RAM totale utilisée en MB via /proc/meminfo (Linux).
    Fallback pseudo-aléatoire sur autres OS.
    """
    try:
        meminfo = {}
        with open("/proc/meminfo") as f:
            for line in f:
                parts = line.split()
                if len(parts) >= 2:
                    meminfo[parts[0].rstrip(":")] = int(parts[1])
        total = meminfo.get("MemTotal", 0)
        avail = meminfo.get("MemAvailable", meminfo.get("MemFree", 0))
        used_kb = total - avail
        return round(used_kb / 1024, 2)
    except Exception:
        import random
        return round(random.uniform(512, 8192), 2)

# ─────────────────────────── Agent TCP ──────────────────────────────────────
class AgentTCP:
    def __init__(self, host, port, agent_id, t_interval):
        self.host = host
        self.port = port
        self.agent_id = agent_id
        self.uuid = str(uuid.uuid4())
        self.hostname = platform.node() or "unknown"
        self.t = t_interval
        self.sock = None
        self._stop = threading.Event()

    def _send(self, msg):
        self.sock.sendall((msg + "\n").encode())

    def _recv(self):
        data = b""
        while not data.endswith(b"\n"):
            chunk = self.sock.recv(1024)
            if not chunk:
                raise ConnectionError("Serveur déconnecté")
            data += chunk
        return data.decode().strip()

    def connect(self):
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.sock.connect((self.host, self.port))
        print(f"[TCP] Connecté à {self.host}:{self.port}")

        # Enregistrement
        self._send(f"HELLO {self.agent_id} {self.hostname} {self.uuid}")
        resp = self._recv()
        if resp != "OK":
            raise RuntimeError(f"HELLO refusé: {resp}")
        print(f"[TCP] Enregistré — id={self.agent_id} uuid={self.uuid}")

    def run(self):
        try:
            self.connect()
            while not self._stop.is_set():
                cpu = get_cpu_pct()
                ram = get_ram_mb()
                ts  = int(time.time())
                self._send(f"REPORT {self.agent_id} {ts} {cpu} {ram}")
                resp = self._recv()
                status = "✓" if resp == "OK" else f"✗ {resp}"
                print(f"[TCP] REPORT cpu={cpu}% ram={ram}MB → {status}")
                self._stop.wait(self.t)
        except KeyboardInterrupt:
            pass
        except Exception as e:
            print(f"[TCP] Erreur : {e}")
        finally:
            self.disconnect()

    def disconnect(self):
        if self.sock:
            try:
                self._send(f"BYE {self.agent_id}")
                print("[TCP] BYE envoyé")
            except Exception:
                pass
            self.sock.close()

    def stop(self):
        self._stop.set()

# ─────────────────────────── Agent UDP ─────────────────────────────────────
class AgentUDP:
    """
    Mode UDP : pas de connexion persistante, pas de handshake.
    Envoie HELLO + REPORTs en datagrams. Pas de BYE garanti.
    """
    def __init__(self, host, port, agent_id, t_interval):
        self.host = host
        self.port = port
        self.agent_id = agent_id
        self.uuid = str(uuid.uuid4())
        self.hostname = platform.node() or "unknown"
        self.t = t_interval
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.sock.settimeout(2.0)
        self._stop = threading.Event()

    def _send(self, msg):
        self.sock.sendto((msg + "\n").encode(), (self.host, self.port))

    def _recv(self):
        try:
            data, _ = self.sock.recvfrom(1024)
            return data.decode().strip()
        except socket.timeout:
            return "(timeout)"

    def run(self):
        print(f"[UDP] Mode UDP — id={self.agent_id} uuid={self.uuid}")
        self._send(f"HELLO {self.agent_id} {self.hostname} {self.uuid}")
        resp = self._recv()
        print(f"[UDP] HELLO → {resp}")
        try:
            while not self._stop.is_set():
                cpu = get_cpu_pct()
                ram = get_ram_mb()
                ts  = int(time.time())
                self._send(f"REPORT {self.agent_id} {ts} {cpu} {ram}")
                resp = self._recv()
                status = "✓" if resp == "OK" else f"✗ {resp}"
                print(f"[UDP] REPORT cpu={cpu}% ram={ram}MB → {status}")
                self._stop.wait(self.t)
        except KeyboardInterrupt:
            pass
        finally:
            self.sock.close()

    def stop(self):
        self._stop.set()

# ─────────────────────────── Attaque simulée ────────────────────────────────
def simulate_attack(host, port, agent_id, num_reports=200):
    """
    Envoie num_reports REPORTs en rafale pour tester la protection anti-flood.
    """
    print(f"[ATTACK] Simulation d'attaque : {num_reports} REPORTs rapides")
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.connect((host, port))
        uid = str(uuid.uuid4())
        sock.sendall(f"HELLO {agent_id} attacker {uid}\n".encode())
        resp = sock.recv(1024).decode().strip()
        print(f"[ATTACK] HELLO → {resp}")
        ts = int(time.time())
        rejected = 0
        for i in range(num_reports):
            sock.sendall(f"REPORT {agent_id} {ts} 99.9 9999\n".encode())
            resp = b""
            while not resp.endswith(b"\n"):
                chunk = sock.recv(256)
                if not chunk:
                    break
                resp += chunk
            resp = resp.decode().strip()
            if "ERROR" in resp:
                rejected += 1
        print(f"[ATTACK] Terminé — {rejected}/{num_reports} messages rejetés (rate-limit)")
        sock.sendall(f"BYE {agent_id}\n".encode())
        sock.close()
    except Exception as e:
        print(f"[ATTACK] Erreur : {e}")

# ─────────────────────────── Point d'entrée ─────────────────────────────────
def main():
    parser = argparse.ArgumentParser(description="Agent de monitoring réseau")
    parser.add_argument("--host",    default="127.0.0.1", help="Adresse du serveur")
    parser.add_argument("--port",    default=9000, type=int)
    parser.add_argument("--id",      default="agent1",   help="Identifiant de l'agent")
    parser.add_argument("--t",       default=5, type=int, help="Intervalle de rapport (s)")
    parser.add_argument("--udp",     action="store_true", help="Utiliser UDP au lieu de TCP")
    parser.add_argument("--attack",  action="store_true", help="Simuler une attaque flood")
    args = parser.parse_args()

    if args.attack:
        simulate_attack(args.host, args.port, args.id + "_attacker")
        return

    if args.udp:
        agent = AgentUDP(args.host, args.port, args.id, args.t)
    else:
        agent = AgentTCP(args.host, args.port, args.id, args.t)

    try:
        agent.run()
    except KeyboardInterrupt:
        agent.stop()

if __name__ == "__main__":
    main()
