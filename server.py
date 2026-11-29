"""
server.py — Monitoring Réseau : Collecteur Central
Architecture TCP multi-threadée avec extensions:
  - Détection d'agents inactifs
  - Export CSV
  - UUID obligatoire
  - Protection contre attaque REPORT massif
"""

import socket
import threading
import time
import csv
import os
import re
from datetime import datetime

# ─────────────────────────── Configuration ──────────────────────────────────
HOST = "0.0.0.0"
PORT = 9000
STATS_INTERVAL = 10          # secondes entre chaque affichage des stats
INACTIVITY_WINDOW = 3        # multiplicateur de T pour détecter inactivité
DEFAULT_T = 5                # T par défaut (secondes)
MAX_REPORTS_PER_SECOND = 10  # protection anti-flood
CSV_FILE = "stats_export.csv"

# ─────────────────────────── État global ────────────────────────────────────
agents_lock = threading.Lock()
agents = {}
# agents[agent_id] = {
#   "hostname": str, "uuid": str,
#   "last_report": float (timestamp),
#   "cpu": float, "ram": float,
#   "t": int, "report_count": int,
#   "last_report_time_window": float, "reports_in_window": int
# }

# ─────────────────────────── Export CSV ─────────────────────────────────────
csv_lock = threading.Lock()

def export_to_csv(agent_id, hostname, uuid, timestamp, cpu, ram):
    """Ajoute une ligne dans le fichier CSV d'export."""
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

# ─────────────────────────── Validation ─────────────────────────────────────
UUID_RE = re.compile(
    r'^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$', re.IGNORECASE
)

def validate_hello(parts):
    """HELLO <agent_id> <hostname> <uuid>"""
    if len(parts) != 4:
        return False, "HELLO requires: HELLO <agent_id> <hostname> <uuid>"
    agent_id, hostname, uuid = parts[1], parts[2], parts[3]
    if ' ' in agent_id:
        return False, "agent_id must not contain spaces"
    if not UUID_RE.match(uuid):
        return False, "uuid must be a valid UUID v4"
    return True, (agent_id, hostname, uuid)

def validate_report(parts):
    """REPORT <agent_id> <timestamp> <cpu_pct> <ram_mb>"""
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

# ─────────────────────────── Gestion client ─────────────────────────────────
def handle_client(conn, addr):
    """Thread dédié à chaque connexion client."""
    print(f"[+] Connexion de {addr}")
    registered_id = None
    try:
        buffer = ""
        while True:
            try:
                data = conn.recv(1024)
            except ConnectionResetError:
                break
            if not data:
                break
            buffer += data.decode("utf-8", errors="replace")
            while "\n" in buffer:
                line, buffer = buffer.split("\n", 1)
                line = line.strip()
                if not line:
                    continue
                parts = line.split()
                cmd = parts[0].upper() if parts else ""

                # ── HELLO ────────────────────────────────────────────────
                if cmd == "HELLO":
                    ok, result = validate_hello(parts)
                    if not ok:
                        conn.sendall(f"ERROR {result}\n".encode())
                        continue
                    agent_id, hostname, uuid = result
                    with agents_lock:
                        agents[agent_id] = {
                            "hostname": hostname, "uuid": uuid,
                            "last_report": None, "cpu": 0.0, "ram": 0.0,
                            "t": DEFAULT_T, "report_count": 0,
                            "last_report_time_window": time.time(),
                            "reports_in_window": 0, "addr": str(addr)
                        }
                    registered_id = agent_id
                    print(f"  [HELLO] agent={agent_id} host={hostname} uuid={uuid}")
                    conn.sendall(b"OK\n")

                # ── REPORT ───────────────────────────────────────────────
                elif cmd == "REPORT":
                    ok, result = validate_report(parts)
                    if not ok:
                        conn.sendall(f"ERROR {result}\n".encode())
                        continue
                    agent_id, timestamp, cpu, ram = result
                    with agents_lock:
                        if agent_id not in agents:
                            conn.sendall(b"ERROR Agent not registered. Send HELLO first.\n")
                            continue
                        ag = agents[agent_id]
                        # Anti-flood
                        now = time.time()
                        if now - ag["last_report_time_window"] >= 1.0:
                            ag["last_report_time_window"] = now
                            ag["reports_in_window"] = 0
                        ag["reports_in_window"] += 1
                        if ag["reports_in_window"] > MAX_REPORTS_PER_SECOND:
                            conn.sendall(b"ERROR Rate limit exceeded. Slow down.\n")
                            continue
                        ag["last_report"] = float(timestamp)
                        ag["cpu"] = cpu
                        ag["ram"] = ram
                        ag["report_count"] += 1
                        hostname = ag["hostname"]
                        uuid = ag["uuid"]
                    export_to_csv(agent_id, hostname, uuid, timestamp, cpu, ram)
                    conn.sendall(b"OK\n")

                # ── BYE ──────────────────────────────────────────────────
                elif cmd == "BYE":
                    if len(parts) < 2:
                        conn.sendall(b"ERROR BYE requires agent_id\n")
                        continue
                    agent_id = parts[1]
                    with agents_lock:
                        if agent_id in agents:
                            del agents[agent_id]
                    registered_id = None
                    print(f"  [BYE]   agent={agent_id}")
                    conn.sendall(b"OK\n")
                    return  # fermeture propre

                else:
                    conn.sendall(f"ERROR Unknown command: {cmd}\n".encode())

    except Exception as e:
        print(f"  [!] Erreur client {addr}: {e}")
    finally:
        if registered_id:
            with agents_lock:
                agents.pop(registered_id, None)
        conn.close()
        print(f"[-] Déconnexion de {addr}")

# ─────────────────────────── Affichage périodique des stats ─────────────────
def stats_loop():
    """Affiche et vérifie les agents toutes les STATS_INTERVAL secondes."""
    while True:
        time.sleep(STATS_INTERVAL)
        now = time.time()
        with agents_lock:
            # Détection d'inactivité
            inactive = []
            for aid, ag in list(agents.items()):
                if ag["last_report"] is None:
                    continue
                window = INACTIVITY_WINDOW * ag["t"]
                if now - ag["last_report"] > window:
                    inactive.append(aid)
            for aid in inactive:
                print(f"  [INACTIF] agent={aid} supprimé (pas de REPORT depuis {INACTIVITY_WINDOW}×T s)")
                del agents[aid]

            active = [ag for ag in agents.values() if ag["last_report"] is not None]
            n = len(active)
            if n == 0:
                print(f"\n{'═'*50}")
                print(f"  Statistiques — {datetime.now().strftime('%H:%M:%S')}")
                print("  Aucun agent actif.")
                print(f"{'═'*50}\n")
            else:
                avg_cpu = sum(a["cpu"] for a in active) / n
                avg_ram = sum(a["ram"] for a in active) / n
                print(f"\n{'═'*50}")
                print(f"  Statistiques — {datetime.now().strftime('%H:%M:%S')}")
                print(f"  Agents actifs   : {n}")
                print(f"  CPU moyen       : {avg_cpu:.1f}%")
                print(f"  RAM moyenne     : {avg_ram:.1f} MB")
                print(f"  {'Agent':<20} {'Host':<15} {'CPU':>6} {'RAM':>8} {'Reports':>8}")
                print(f"  {'-'*20} {'-'*15} {'-'*6} {'-'*8} {'-'*8}")
                for aid, ag in agents.items():
                    if ag["last_report"] is not None:
                        print(f"  {aid:<20} {ag['hostname']:<15} {ag['cpu']:>5.1f}% {ag['ram']:>7.0f}MB {ag['report_count']:>8}")
                print(f"{'═'*50}\n")

# ─────────────────────────── Serveur principal ──────────────────────────────
def main():
    print(f"Serveur de monitoring démarré sur {HOST}:{PORT}")
    print(f"Export CSV : {CSV_FILE}")

    t = threading.Thread(target=stats_loop, daemon=True)
    t.start()

    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as srv:
        srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        srv.bind((HOST, PORT))
        srv.listen()
        print("En attente de connexions...\n")
        while True:
            conn, addr = srv.accept()
            ct = threading.Thread(target=handle_client, args=(conn, addr), daemon=True)
            ct.start()

if __name__ == "__main__":
    main()
