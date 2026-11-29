"""
server_udp.py — Extension UDP du serveur de monitoring
Écoute sur le même port que le serveur TCP (par défaut 9001 pour ne pas entrer en conflit).
Gère les mêmes messages HELLO / REPORT / BYE mais sans connexion persistante.
"""

import socket
import threading
import time
import csv
import os
import re
from datetime import datetime

# Importe les agents et le lock depuis server.py si lancé en même processus,
# sinon maintient son propre état (usage standalone).
try:
    from server import agents, agents_lock, export_to_csv, UUID_RE, validate_hello, validate_report
    SHARED_STATE = True
except ImportError:
    SHARED_STATE = False
    agents_lock = threading.Lock()
    agents = {}
    UUID_RE = re.compile(
        r'^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$', re.IGNORECASE
    )
    CSV_FILE = "stats_export_udp.csv"
    csv_lock = threading.Lock()

    def export_to_csv(agent_id, hostname, uuid, timestamp, cpu, ram):
        file_exists = os.path.isfile(CSV_FILE)
        with csv_lock:
            with open(CSV_FILE, "a", newline="") as f:
                writer = csv.writer(f)
                if not file_exists:
                    writer.writerow(["datetime", "agent_id", "hostname", "uuid",
                                     "unix_timestamp", "cpu_pct", "ram_mb"])
                writer.writerow([
                    datetime.fromtimestamp(float(timestamp)).strftime("%Y-%m-%d %H:%M:%S"),
                    agent_id, hostname, uuid, timestamp, cpu, ram
                ])

    def validate_hello(parts):
        if len(parts) != 4:
            return False, "HELLO requires: HELLO <agent_id> <hostname> <uuid>"
        agent_id, hostname, uuid = parts[1], parts[2], parts[3]
        if ' ' in agent_id:
            return False, "agent_id must not contain spaces"
        if not UUID_RE.match(uuid):
            return False, "uuid must be a valid UUID v4"
        return True, (agent_id, hostname, uuid)

    def validate_report(parts):
        if len(parts) != 5:
            return False, "REPORT requires: REPORT <agent_id> <timestamp> <cpu_pct> <ram_mb>"
        agent_id, timestamp, cpu_str, ram_str = parts[1], parts[2], parts[3], parts[4]
        try:
            cpu = float(cpu_str)
            ram = float(ram_str)
        except ValueError:
            return False, "cpu_pct and ram_mb must be numeric"
        if not (0.0 <= cpu <= 100.0):
            return False, "cpu_pct must be between 0 and 100"
        if ram < 0:
            return False, "ram_mb must be >= 0"
        return True, (agent_id, timestamp, cpu, ram)

UDP_HOST = "0.0.0.0"
UDP_PORT = 9001
STATS_INTERVAL = 10
INACTIVITY_WINDOW = 3
DEFAULT_T = 5

# ─────────────────────────── Affichage périodique des stats ─────────────────
def stats_loop():
    """Affiche les statistiques et détecte les agents inactifs toutes les STATS_INTERVAL secondes."""
    while True:
        time.sleep(STATS_INTERVAL)
        now = time.time()
        with agents_lock:
            # Détection d'inactivité
            inactive = []
            for aid, ag in list(agents.items()):
                if ag.get("last_report") is None:
                    continue
                window = INACTIVITY_WINDOW * ag.get("t", DEFAULT_T)
                if now - ag["last_report"] > window:
                    inactive.append(aid)
            for aid in inactive:
                print(f"  [INACTIF-UDP] agent={aid} supprimé (pas de REPORT depuis {INACTIVITY_WINDOW}×T s)")
                del agents[aid]

            active = [ag for ag in agents.values() if ag.get("last_report") is not None]
            n = len(active)
            from datetime import datetime
            print(f"\n{'═'*50}")
            print(f"  [UDP] Statistiques — {datetime.now().strftime('%H:%M:%S')}")
            if n == 0:
                print("  Aucun agent UDP actif.")
            else:
                avg_cpu = sum(a["cpu"] for a in active) / n
                avg_ram = sum(a["ram"] for a in active) / n
                print(f"  Agents actifs   : {n}")
                print(f"  CPU moyen       : {avg_cpu:.1f}%")
                print(f"  RAM moyenne     : {avg_ram:.1f} MB")
                print(f"  {'Agent':<20} {'Host':<15} {'CPU':>6} {'RAM':>8} {'Reports':>8}")
                print(f"  {'-'*20} {'-'*15} {'-'*6} {'-'*8} {'-'*8}")
                for aid, ag in agents.items():
                    if ag.get("last_report") is not None:
                        print(f"  {aid:<20} {ag['hostname']:<15} {ag['cpu']:>5.1f}% {ag['ram']:>7.0f}MB {ag['report_count']:>8}")
            print(f"{'═'*50}\n")

def udp_server():
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.bind((UDP_HOST, UDP_PORT))
    print(f"[UDP] Serveur UDP démarré sur {UDP_HOST}:{UDP_PORT}")

    while True:
        try:
            data, addr = sock.recvfrom(2048)
            line = data.decode("utf-8", errors="replace").strip()
            if not line:
                continue
            parts = line.split()
            cmd = parts[0].upper() if parts else ""

            if cmd == "HELLO":
                ok, result = validate_hello(parts)
                if not ok:
                    sock.sendto(f"ERROR {result}\n".encode(), addr)
                    continue
                agent_id, hostname, uuid_val = result
                with agents_lock:
                    agents[agent_id] = {
                        "hostname": hostname, "uuid": uuid_val,
                        "last_report": None, "cpu": 0.0, "ram": 0.0,
                        "t": 5, "report_count": 0,
                        "last_report_time_window": time.time(),
                        "reports_in_window": 0, "addr": str(addr),
                        "transport": "UDP"
                    }
                print(f"[UDP] HELLO agent={agent_id} from {addr}")
                sock.sendto(b"OK\n", addr)

            elif cmd == "REPORT":
                ok, result = validate_report(parts)
                if not ok:
                    sock.sendto(f"ERROR {result}\n".encode(), addr)
                    continue
                agent_id, timestamp, cpu, ram = result
                with agents_lock:
                    if agent_id not in agents:
                        sock.sendto(b"ERROR Not registered\n", addr)
                        continue
                    ag = agents[agent_id]
                    ag["last_report"] = float(timestamp)
                    ag["cpu"] = cpu
                    ag["ram"] = ram
                    ag["report_count"] += 1
                    hostname = ag["hostname"]
                    uuid_val = ag["uuid"]
                export_to_csv(agent_id, hostname, uuid_val, timestamp, cpu, ram)
                sock.sendto(b"OK\n", addr)

            elif cmd == "BYE":
                if len(parts) >= 2:
                    agent_id = parts[1]
                    with agents_lock:
                        agents.pop(agent_id, None)
                    print(f"[UDP] BYE agent={agent_id}")
                sock.sendto(b"OK\n", addr)

            else:
                sock.sendto(f"ERROR Unknown command: {cmd}\n".encode(), addr)

        except Exception as e:
            print(f"[UDP] Erreur : {e}")

if __name__ == "__main__":
    t = threading.Thread(target=stats_loop, daemon=True)
    t.start()
    udp_server()