"""
V Hunt — Honeypot Integration
Simple TCP honeypot that logs connection attempts and auto-adds
hitting IPs as high-confidence IOCs in the V Hunt database.
Defensive tool for detecting unauthorized scanning/probing activity.
"""
import socket
import threading
import json
import logging
from datetime import datetime
from pathlib import Path
from typing import Dict, List

LOG_FILE = Path("/opt/vhunt/data/honeypot.log")
RUNNING = {}  # port -> thread


def _handle_connection(conn, addr, port: int, service_name: str):
    """Handle incoming honeypot connection."""
    ip = addr[0]
    timestamp = datetime.now().isoformat()

    # Log the hit
    entry = {
        "timestamp": timestamp,
        "ip": ip,
        "port": port,
        "service": service_name,
    }

    try:
        # Try to read banner/data (1 second timeout)
        conn.settimeout(1)
        try:
            data = conn.recv(256)
            entry["data"] = data.hex()[:100] if data else ""
        except Exception:
            entry["data"] = ""

        # Send fake banner to appear legitimate
        banners = {
            22:   b"SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.1\r\n",
            23:   b"\xff\xfd\x01\xff\xfd\x1f\xff\xfd!\xff\xfd\"\xff\xfe\x05\xff\xfb!",
            3389: b"\x03\x00\x00\x13\x0e\xd0\x00\x00\x124\x00\x02\x00\x08\x00\x00\x00\x00\x00",
            80:   b"HTTP/1.1 200 OK\r\nServer: Apache/2.4.54\r\n\r\n",
            443:  b"HTTP/1.1 200 OK\r\nServer: nginx/1.18.0\r\n\r\n",
            21:   b"220 FTP Server ready.\r\n",
            25:   b"220 mail.server.com ESMTP Postfix\r\n",
        }
        if port in banners:
            try:
                conn.send(banners[port])
            except Exception:
                pass

    except Exception:
        pass
    finally:
        try:
            conn.close()
        except Exception:
            pass

    # Store IOC in V Hunt DB
    _store_honeypot_ioc(ip, port, service_name, entry.get("data", ""))

    # Log to file
    with open(LOG_FILE, "a") as f:
        f.write(json.dumps(entry) + "\n")

    print(f"[HONEYPOT] {timestamp} — {ip}:{port} ({service_name})")


def _store_honeypot_ioc(ip: str, port: int, service: str, data: str = ""):
    """Add hitting IP as high-confidence IOC in V Hunt DB."""
    try:
        from core.config import get_db, init_db
        init_db()
        conn = get_db()
        c = conn.cursor()
        c.execute("""
            INSERT INTO iocs (value, type, source, confidence, malware_family,
                            tags, raw_data, created_at)
            VALUES (?, 'ip', 'honeypot', 95, '',
                    ?, ?, datetime('now'))
            ON CONFLICT DO NOTHING
        """, (
            ip,
            json.dumps([f"honeypot_hit", f"port_{port}", service]),
            json.dumps({"port": port, "service": service, "data": data[:50]}),
        ))
        conn.commit()
        conn.close()
    except Exception as e:
        print(f"[HONEYPOT] DB store error: {e}")


def start_honeypot(ports: List[int] = None) -> Dict:
    """Start honeypot listeners on specified ports."""
    if ports is None:
        ports = [2222, 8080, 2323]  # Safe non-privileged ports

    service_map = {
        2222: "SSH", 2323: "Telnet", 8080: "HTTP",
        8443: "HTTPS", 2121: "FTP", 2525: "SMTP",
        13389: "RDP", 1433: "MSSQL", 3307: "MySQL",
    }

    started = []
    for port in ports:
        if port in RUNNING:
            continue
        service = service_map.get(port, f"port_{port}")
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            sock.bind(("0.0.0.0", port))
            sock.listen(5)
            sock.settimeout(1)

            def _listener(s=sock, p=port, svc=service):
                while p in RUNNING:
                    try:
                        conn, addr = s.accept()
                        t = threading.Thread(
                            target=_handle_connection,
                            args=(conn, addr, p, svc),
                            daemon=True
                        )
                        t.start()
                    except socket.timeout:
                        continue
                    except Exception:
                        break
                s.close()

            t = threading.Thread(target=_listener, daemon=True)
            RUNNING[port] = t
            t.start()
            started.append({"port": port, "service": service, "status": "listening"})
            print(f"[HONEYPOT] Listening on port {port} ({service})")
        except Exception as e:
            started.append({"port": port, "service": service, "status": f"error: {e}"})

    return {"started": started, "total_active": len(RUNNING)}


def stop_honeypot(port: int = None):
    """Stop honeypot listeners."""
    if port:
        RUNNING.pop(port, None)
    else:
        RUNNING.clear()


def get_honeypot_stats() -> Dict:
    """Get honeypot hit statistics."""
    if not LOG_FILE.exists():
        return {"total_hits": 0, "unique_ips": 0, "top_ports": {}, "recent": [], "active_ports": list(RUNNING.keys())}

    hits = []
    try:
        with open(LOG_FILE) as f:
            for line in f:
                try:
                    hits.append(json.loads(line.strip()))
                except Exception:
                    pass
    except Exception:
        pass

    if not hits:
        return {"total_hits": 0, "unique_ips": 0, "top_ports": {}, "recent": []}

    unique_ips = len(set(h["ip"] for h in hits))
    port_counts = {}
    for h in hits:
        p = str(h.get("port", "?"))
        port_counts[p] = port_counts.get(p, 0) + 1

    top_ports = dict(sorted(port_counts.items(), key=lambda x: x[1], reverse=True)[:5])

    return {
        "total_hits": len(hits),
        "unique_ips": unique_ips,
        "top_ports": top_ports,
        "recent": hits[-10:],
        "active_ports": list(RUNNING.keys()),
    }
