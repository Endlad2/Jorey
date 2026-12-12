#!/usr/bin/env python3
"""Exercise the actual local binaries and benchmark each outer transport."""
import argparse
import contextlib
import hashlib
import http.server
from pathlib import Path
import re
import socket
import struct
import subprocess
import tempfile
import threading
import time

ROOT = Path(__file__).resolve().parents[1]
HEADER = struct.Struct("<IBBHIIII")


def run(*args, **kwargs):
    return subprocess.run(args, check=True, **kwargs)


def free_port():
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


def wait_started(process, log, readiness):
    deadline = time.monotonic() + 10
    while time.monotonic() < deadline:
        text = log.read_text()
        match = re.search(readiness, text)
        if match:
            return [int(port) for port in match.groups()]
        if process.poll() is not None:
            raise RuntimeError(text)
        time.sleep(0.05)
    raise RuntimeError(f"start timed out: {log.read_text()}")


@contextlib.contextmanager
def process(log, *args):
    with log.open("wb") as fd:
        child = subprocess.Popen(args, stdout=fd, stderr=fd)
        try:
            yield child
        finally:
            child.terminate()
            try:
                child.wait(timeout=3)
            except subprocess.TimeoutExpired:
                child.kill()
                child.wait()


class Origin(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        payload = self.server.payload if self.path == "/bench" else b"jorey-kcp-ok"
        self.send_response(200)
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        self.wfile.write(payload)

    def log_message(self, *_):
        pass


def kcp_probe(port, origin):
    conv = 0x40734262
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.connect(("127.0.0.1", port))
        sock.settimeout(0.3)
        seq = 0
        received = 0
        result = bytearray()

        def request(data, expected):
            nonlocal seq, received
            packet = HEADER.pack(conv, 81, 0, 64, 0, seq, received, len(data)) + data
            seq += 1
            deadline = time.monotonic() + 6
            sock.send(packet)
            while time.monotonic() < deadline:
                if expected(result):
                    return bytes(result)
                try:
                    pending = sock.recv(1400)
                except socket.timeout:
                    sock.send(packet)
                    continue
                while pending:
                    remote_conv, command, _, _, timestamp, sn, _, length = HEADER.unpack_from(pending)
                    assert remote_conv == conv
                    segment = pending[HEADER.size:HEADER.size + length]
                    pending = pending[HEADER.size + length:]
                    if command == 81:
                        if sn == received:
                            result.extend(segment)
                            received += 1
                        if sn < received:
                            sock.send(HEADER.pack(conv, 82, 0, 64, timestamp, sn, received, 0))
            raise TimeoutError("KCP probe timed out")

        assert request(bytes([5, 1, 0]), lambda data: len(data) >= 2) == bytes([5, 0])
        result.clear()
        cmd = bytes([5, 1, 0, 1, 127, 0, 0, 1]) + origin.to_bytes(2, "big")
        assert request(cmd, lambda data: len(data) >= 10)[:2] == bytes([5, 0])
        result.clear()
        reply = request(b"GET /probe HTTP/1.0\r\n\r\n", lambda data: data.endswith(b"jorey-kcp-ok"))
        assert reply.startswith(b"HTTP/1.0 200")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--binary", type=Path, default=ROOT / "target/release/jorey")
    parser.add_argument("--mib", type=int, default=16)
    args = parser.parse_args()
    if args.mib < 1:
        parser.error("--mib must be positive")
    binary = args.binary.resolve()
    try:
        free_port()
    except PermissionError as error:
        parser.exit(1, f"Local socket access is blocked: {error}\n")

    with tempfile.TemporaryDirectory(prefix="jorey-smoke-") as work, \
            http.server.ThreadingHTTPServer(("127.0.0.1", 0), Origin) as origin:
        root = Path(work)
        pattern = b"jorey-proxy-test"
        size = args.mib * 1024 * 1024
        origin.payload = (pattern * (size // len(pattern) + 1))[:size]
        digest = hashlib.sha256(origin.payload).digest()
        thread = threading.Thread(target=origin.serve_forever, daemon=True)
        thread.start()
        psk, cert, key = [root / name for name in ("psk", "cert.pem", "key.pem")]
        psk.touch(mode=0o600)
        psk.write_text(run(binary, "keygen", capture_output=True, text=True).stdout)
        run("openssl", "req", "-x509", "-nodes", "-newkey", "ec",
            "-pkeyopt", "ec_paramgen_curve:prime256v1", "-days", "1",
            "-subj", "/CN=localhost", "-addext", "subjectAltName=DNS:localhost",
            "-addext", "basicConstraints=critical,CA:FALSE", "-keyout", key, "-out", cert,
            capture_output=True)
        server_log = root / "server.log"
        try:
            with process(server_log, binary, "server", "--cert", cert, "--key", key,
                         "--psk-file", psk, "--wss", "127.0.0.1:0", "--https", "127.0.0.1:0") as server:
                wss, https = wait_started(server, server_log, r"WSS 127\.0\.0\.1:(\d+) \| HTTPS 127\.0\.0\.1:(\d+)")
                profiles = run(binary, "profiles", capture_output=True, text=True).stdout.splitlines()
                seeds = {}
                for i in range(100):
                    seed = f"smoke-{i}"
                    choice = int(run(binary, "select", seed, capture_output=True, text=True).stdout.split()[0])
                    name, transport = profiles[choice].split()[1:3]
                    if name.startswith("photo-"):
                        seeds.setdefault("HTTPS", seed)
                    if transport == "WSS":
                        seeds.setdefault("WSS", seed)
                    if len(seeds) == 2:
                        break
                assert len(seeds) == 2
                for transport, seed in sorted(seeds.items()):
                    client_log = root / "client.log"
                    with process(client_log, binary, "client", "--ca", cert, "--psk-file", psk, "--seed", seed,
                                 "--socks", "127.0.0.1:0", "--kcp", "127.0.0.1:0",
                                 "--wss", f"127.0.0.1:{wss}", "--https", f"127.0.0.1:{https}") as client:
                        socks, kcp = wait_started(client, client_log, r"SOCKS5 127\.0\.0\.1:(\d+) \| KCP 127\.0\.0\.1:(\d+)")
                        response = run("curl", "--silent", "--show-error", "--fail", "--max-time", "60",
                                       "--noproxy", "", "--socks5-hostname", f"127.0.0.1:{socks}",
                                       "--output", str(root / "body"), "--write-out", "%{speed_download}",
                                       f"http://127.0.0.1:{origin.server_port}/bench", capture_output=True)
                        assert hashlib.sha256((root / "body").read_bytes()).digest() == digest
                        kcp_probe(kcp, origin.server_port)
                        print(f"{transport}: {float(response.stdout) * 8 / 1e6:.2f} Mbit/s, SHA-256 verified, KCP OK")
        finally:
            origin.shutdown()
            thread.join()


if __name__ == "__main__":
    main()
