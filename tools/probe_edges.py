#!/usr/bin/env python3
"""Edge-input probe: what does THIS Python's http.server do for the raw
bytes the adversarial batteries send? Starts an isolated agent (temp dir,
test token, kill/power disabled), sends each probe, prints repr + status.
Run inside WSL: python3 tools/probe_edges.py
"""
import json, os, socket, subprocess, sys, tempfile, time

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
PORT = 8799
AUTH = "probe-token-abc"

def start():
    tmp = tempfile.mkdtemp(prefix="pulse_probe_")
    dst = os.path.join(tmp, "agent.py")
    import shutil
    shutil.copyfile(os.path.join(HERE, "agent.py"), dst)
    with open(os.path.join(tmp, "config.json"), "w") as f:
        json.dump({"port": PORT, "token": AUTH, "enableKill": False,
                   "enablePower": False, "sampleIntervalSeconds": 0.5}, f)
    proc = subprocess.Popen([sys.executable, dst], cwd=tmp,
                            stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
    for _ in range(80):
        try:
            socket.create_connection(("127.0.0.1", PORT), timeout=1).close()
            # wait for first snapshot too (cold-start race in batteries)
            s = socket.create_connection(("127.0.0.1", PORT), timeout=2)
            s.sendall(b"GET /snapshot HTTP/1.1\r\nHost: t\r\n"
                      b"X-Pulse-Token: " + AUTH.encode() + b"\r\n\r\n")
            data = s.recv(65536)
            s.close()
            if b"200" in data.split(b"\r\n")[0]:
                return tmp, proc
        except OSError:
            if proc.poll() is not None:
                raise RuntimeError("agent died")
        time.sleep(0.25)
    raise RuntimeError("agent never came up")

def raw(payload, timeout=3):
    s = socket.create_connection(("127.0.0.1", PORT), timeout=timeout)
    s.settimeout(timeout)
    s.sendall(payload)
    data = b""
    try:
        while True:
            chunk = s.recv(65536)
            if not chunk:
                break
            data += chunk
            if b"\r\n\r\n" in data and len(data) > 200:
                break
    except socket.timeout:
        data += b"<TIMEOUT>"
    finally:
        s.close()
    return data

def status_of(data):
    first = data.split(b"\r\n", 1)[0]
    parts = first.split(b" ")
    if len(parts) >= 2 and parts[0].startswith(b"HTTP/"):
        try:
            return int(parts[1])
        except ValueError:
            return None
    return None

def main():
    tmp, proc = start()
    try:
        probes = [
            ("empty_method", b" HTTP/1.1\r\nHost: t\r\n\r\n"),
            ("http09_get", b"GET /health\r\n"),
            ("http09_post", b"POST /x\r\n"),
            ("http2_version", b"GET /health HTTP/2.0\r\nHost: t\r\n\r\n"),
            ("ftp_version", b"GET /health FTP/1.0\r\nHost: t\r\n\r\n"),
            ("four_words", b"GET /health HTTP/1.1 extra\r\nHost: t\r\n\r\n"),
            ("double_space", b"GET  /health HTTP/1.1\r\nHost: t\r\n\r\n"),
        ]
        for name, payload in probes:
            data = raw(payload)
            print("%-16s status=%-5s first80=%r" % (name, status_of(data), data[:80]))
        # health still fine?
        s = socket.create_connection(("127.0.0.1", PORT), timeout=3)
        s.sendall(b"GET /health HTTP/1.1\r\nHost: t\r\n\r\n")
        print("health_after:", s.recv(4096).split(b"\r\n")[0])
        s.close()
        log = os.path.join(tmp, "agent.log")
        if os.path.exists(log):
            txt = open(log, errors="replace").read()
            print("agent.log tracebacks:", txt.count("Traceback"))
    finally:
        proc.terminate()
        try:
            err = proc.stderr.read().decode(errors="replace")
        except Exception:
            err = ""
        proc.wait(timeout=10)
        print("stderr tracebacks:", err.count("Traceback"), err[-300:] if "Traceback" in err else "")
        import shutil
        shutil.rmtree(tmp, ignore_errors=True)

if __name__ == "__main__":
    main()