"""
Pwnagotchi Control - serveur web local pour piloter l'ESP (COM7) via serie.
Usage : python server.py [PORT_COM] [PORT_HTTP]   -> http://localhost:8077
"""
import json
import os
import re
import struct
import sys
import threading
import socket
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlparse, parse_qs

import serial

COM_PORT = sys.argv[1] if len(sys.argv) > 1 else "COM7"
HTTP_PORT = int(sys.argv[2]) if len(sys.argv) > 2 else 8077
HERE = os.path.dirname(os.path.abspath(__file__))

ser = None
lock = threading.RLock()  # RLock: evite deadlock verrou imbrique (handle_line HS:/HSF:)
state = {
    "status": None,        # dernier JSON "ST:" de la carte
    "status_ts": 0,
    "aps": None,           # dernier JSON "APS:" (liste des reseaux)
    "aps_ts": 0,
    "aps_requested": 0,    # anti-spam du LIST
    "raw": "",
    "hs_n": 0,
    "hs_frames": {},
    "hs_requested": 0,
    "log": [],
}


def log(msg):
    with lock:
        state["log"].append(f"[{time.strftime('%H:%M:%S')}] {msg}")
        del state["log"][:-120]


def serial_reader():
    global ser
    buf = b""
    while True:
        try:
            if ser is None:
                ser = serial.Serial(COM_PORT, 115200, timeout=1)
                log(f"connecte sur {COM_PORT}")
            chunk = ser.read(512)
            if chunk:
                buf += chunk
                while b"\n" in buf:
                    line, buf = buf.split(b"\n", 1)
                    handle_line(line.decode("utf-8", "replace").strip())
        except serial.SerialException as e:
            log(f"serie erreur: {e}")
            try:
                if ser:
                    ser.close()
            except Exception:
                pass
            ser = None
            time.sleep(3)
        except Exception as e:  # noqa
            log(f"exception: {e}")
            time.sleep(2)


def handle_line(line):
    if not line:
        return
    log(line)
    now = time.time()
    with lock:
        state["raw"] = line[-500:]
        if line.startswith("ST:"):
            try:
                state["status"] = json.loads(line[3:])
                state["status_ts"] = now
            except json.JSONDecodeError:
                pass
        elif line.startswith("APS:"):
            try:
                state["aps"] = json.loads(line[4:])
                state["aps_ts"] = now
            except json.JSONDecodeError:
                pass
        elif line.startswith("HS:"):
            with lock:
                state["hs_frames"] = {}
                try: state["hs_n"] = int(line[3:])
                except ValueError: state["hs_n"] = 0
        elif line.startswith("HSF:"):
            parts = line.split(":", 3)
            if len(parts) == 4:
                try:
                    with lock:
                        state["hs_frames"][int(parts[1])] = {"rssi": int(parts[2]), "hex": parts[3]}
                except ValueError:
                    pass


def send_cmd(cmd):
    global ser
    if ser is None or not ser.is_open:
        return False
    try:
        ser.write((cmd + "\n").encode())
        return True
    except serial.SerialException as e:
        log(f"write erreur: {e}")
        return False


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def _send(self, code, body, ctype="application/json"):
        data = body.encode("utf-8") if isinstance(body, str) else body
        self.send_response(code)
        self.send_header("Content-Type", ctype + ("; charset=utf-8" if ctype in ("application/json", "text/html") else ""))
        self.send_header("Cache-Control", "no-store")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        try:
            self.wfile.write(data)
        except BrokenPipeError:
            pass

    def do_GET(self):
        u = urlparse(self.path)
        if u.path == "/status":
            with lock:
                snap = {
                    "raw": state["raw"],
                    "status": state["status"],
                    "age": round(time.time() - state["status_ts"], 1) if state["status_ts"] else None,
                    "log": state["log"][-25:],
                }
            return self._send(200, json.dumps(snap))
        if u.path == "/aps":
            # rafraichit la liste au plus toutes les 4 s
            with lock:
                stale = time.time() - state["aps_requested"] > 4
            if stale:
                send_cmd("LIST")
                with lock:
                    state["aps_requested"] = time.time()
                time.sleep(1.2)  # laisse la carte repondre
            with lock:
                payload = json.dumps({"aps": state["aps"], "age": round(time.time() - state["aps_ts"], 1) if state["aps_ts"] else None})
            return self._send(200, payload)
        if u.path == "/":
            with open(os.path.join(HERE, "index.html"), "rb") as f:
                return self._send(200, f.read(), "text/html")
        if u.path == "/sim":
            with open(os.path.join(HERE, "sim.html"), "rb") as f:
                return self._send(200, f.read(), "text/html")
        if u.path == "/hs":
            with lock:
                stale = time.time() - state.get("hs_requested", 0) > 3
            if stale:
                send_cmd("DUMPHS")
                with lock:
                    state["hs_requested"] = time.time()
                time.sleep(1.0)
            with lock:
                frames = []
                for i in sorted(state["hs_frames"]):
                    f = state["hs_frames"][i]
                    bssid, size = "?", 0
                    try:
                        rawb = bytes.fromhex(f["hex"])
                        size = len(rawb)
                        if len(rawb) >= 16:
                            bssid = ":".join(f"{b:02X}" for b in rawb[10:16])
                    except ValueError:
                        pass
                    frames.append({"i": i, "rssi": f["rssi"], "size": size, "bssid": bssid})
                payload = json.dumps({"n": state.get("hs_n", 0), "frames": frames})
            return self._send(200, payload)
        if u.path == "/hs/export":
            send_cmd("DUMPHS")
            time.sleep(1.2)
            with lock:
                frames = dict(state["hs_frames"])
            if not frames:
                return self._send(400, json.dumps({"ok": False, "error": "aucun handshake en buffer (la carte n'en a pas encore capte)"}))
            name = time.strftime("handshakes_%Y%m%d_%H%M%S.pcap")
            written = 0
            with open(os.path.join(HERE, name), "wb") as f:
                f.write(struct.pack("<IHHiIII", 0xa1b2c3d4, 2, 4, 0, 0, 105, 0))
                for i in sorted(frames):
                    try:
                        rawb = bytes.fromhex(frames[i]["hex"])
                    except ValueError:
                        continue
                    ts = int(time.time())
                    f.write(struct.pack("<IIII", ts & 0xFFFFFFFF, 0, len(rawb), len(rawb)))
                    f.write(rawb)
                    written += 1
            return self._send(200, json.dumps({"ok": True, "file": name, "count": written}))
        if u.path == "/cmd":
            qs = parse_qs(u.query)
            c_ = (qs.get("c", [""])[0] or "").upper()
            if c_ in ("SCAN", "SAVE", "RESET", "PING", "STATUS", "SPMON", "SPMOFF", "TGTOFF") or re.match(r"^PAGE[0-3]$|^TGT:[0-9A-F]{2}(:[0-9A-F]{2}){5}$|^FHS:[0-9A-F]{2}(:[0-9A-F]{2}){5}:[1-9][0-9]?$", c_):
                return self._send(200, json.dumps({"ok": send_cmd(c_)}))
            return self._send(400, json.dumps({"ok": False, "error": "cmd inconnue"}))
        # fichiers statiques du kit DA (kit/, fonts/, assets/)
        safe = os.path.normpath(u.path.lstrip("/")).replace("\\", os.sep)
        full = os.path.join(HERE, safe)
        if u.path != "/" and not safe.startswith("..") and os.path.isfile(full):
            ctype = "text/html" if full.endswith(".html") else "text/css" if full.endswith(".css") else \
                    "application/javascript" if full.endswith(".js") else \
                    "font/truetype" if full.endswith(".ttf") else \
                    "image/png" if full.endswith(".png") else "image/x-icon" if full.endswith(".ico") else "application/octet-stream"
            with open(full, "rb") as f:
                return self._send(200, f.read(), ctype)
        return self._send(404, '{"error":"not found"}')

    def do_POST(self):
        u = urlparse(self.path)
        if u.path == "/cmd":
            qs = parse_qs(u.query)
            cmd = (qs.get("c", [""])[0] or "").upper()
            if cmd in ("SCAN", "SAVE", "RESET", "PING", "STATUS", "SPMON", "SPMOFF") or re.match(r"^PAGE[0-3]$", cmd):
                return self._send(200, json.dumps({"ok": send_cmd(cmd)}))
            return self._send(400, json.dumps({"ok": False, "error": "cmd inconnue"}))
        return self._send(404, '{"error":"not found"}')


_guard = None

def main():
    global _guard
    # garde instance unique: port de garde dedie sans SO_REUSEADDR -> 2e instance refusee proprement
    try:
        _guard = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        _guard.bind(("127.0.0.1", HTTP_PORT + 1000))
    except OSError:
        print(f"PigeonGotchi tourne deja (port {HTTP_PORT}) - instance ignoree.")
        return
    print(f"PigeonGotchi -> http://localhost:{HTTP_PORT} (serie {COM_PORT})")
    threading.Thread(target=serial_reader, daemon=True).start()
    ThreadingHTTPServer.allow_reuse_address = 0
    try:
        ThreadingHTTPServer(("127.0.0.1", HTTP_PORT), Handler).serve_forever()
    except OSError as e:
        print(f"\n=== PigeonGotchi tourne deja sur le port {HTTP_PORT} ===")
        print("=== Cette instance est un doublon: ferme les fenetres en trop,")
        print("=== ou garde celle qui affichait 'PigeonGotchi -> http://localhost:...'. ===")
        print(f"=== (detail technique: {e}) ===")


if __name__ == "__main__":
    import faulthandler
    _fl = open(os.path.join(HERE, "server_trace.log"), "a", encoding="utf-8")
    faulthandler.enable(file=_fl)
    faulthandler.dump_traceback_later(25, repeat=True, file=_fl)
    import traceback
    try:
        main()
    except BaseException:
        with open(os.path.join(HERE, "server_error.log"), "a", encoding="utf-8") as f:
            f.write("=== crash " + time.strftime("%H:%M:%S") + " ===\n" + traceback.format_exc())
        raise
