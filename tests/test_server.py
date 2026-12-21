"""Black-box checks against the actual release binary, on loopback only."""

import base64
import contextlib
import http.client
import json
import os
from pathlib import Path
import socket
import subprocess
import tempfile
import time
import unittest
import uuid

ROOT = Path(__file__).resolve().parents[1]
XRAY = ROOT / "dist/xray"
LOCAL = "127.0.0.1"
ENV = {"TOKIO_WORKER_THREADS": "2", "PATH": os.defpath}


def listener():
    sock = socket.socket()
    sock.settimeout(4)
    sock.bind((LOCAL, 0))
    sock.listen()
    return sock


def configuration(placement="header"):
    inbound = json.loads((ROOT / "deploy/inbound.json").read_text())
    with listener() as http, listener() as api:
        inbound.update(listen=LOCAL, port=http.getsockname()[1])
        address = f"{LOCAL}:{api.getsockname()[1]}"
    inbound["streamSettings"]["xhttpSettings"]["extra"]["uplinkDataPlacement"] = placement
    # Only the test target needs the loopback exception.
    local = {"action": "allow", "ip": ["127.0.0.1/32"], "network": ["tcp"]}
    return {
        "inbounds": [inbound],
        "outbounds": [{"tag": "direct", "protocol": "freedom", "settings": {"finalRules": [local]}}],
        "api": {"tag": "api", "listen": address, "services": ["HandlerService", "StatsService"]},
        "stats": {},
    }


@contextlib.contextmanager
def server(config, **options):
    port = config["inbounds"][0]["port"]
    with tempfile.TemporaryFile() as logs, subprocess.Popen(
        [XRAY, "run", "-c", "stdin:", "-format", "json"],
        stdin=subprocess.PIPE, stderr=logs, stdout=logs, env={**ENV, **options},
    ) as proc:
        try:
            proc.stdin.write(json.dumps(config).encode())
            proc.stdin.close()
            for _ in range(300):
                if proc.poll() is not None:
                    logs.seek(0)
                    raise RuntimeError(logs.read().decode())
                try:
                    with socket.create_connection((LOCAL, port), timeout=1):
                        break
                except OSError:
                    time.sleep(0.01)
            else:
                raise TimeoutError("XHTTP listener did not start")
            yield port, proc
        finally:
            if proc.poll() is None:
                proc.terminate()
            try:
                code = proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                proc.kill()
                raise
            if code:
                logs.seek(0)
                raise RuntimeError(logs.read().decode())


class ServerTests(unittest.TestCase):
    def test_environment_validation(self):
        for key, value in [("SPEED_CHANNEL", "-1"), ("SPEED_USER", "2.5"),
                           ("ORIGIN_CDN_SESSION_SCOPE", "invalid")]:
            with self.subTest(key=key):
                run = subprocess.run(
                    [XRAY, "run", "-test", "-c", "stdin:"], timeout=5,
                    input=json.dumps(configuration()), text=True, capture_output=True,
                    env={**ENV, key: value},
                )
                self.assertNotEqual(run.returncode, 0)
                self.assertIn(key, run.stderr)

    def test_control_api(self):
        config = configuration()

        def api(command, *args):
            return subprocess.check_output(
                [XRAY, "api", command, "--server=" + config["api"]["listen"], *args],
                timeout=5, env=ENV,
            )

        with server(config), tempfile.TemporaryDirectory() as td:
            account = {"id": str(uuid.uuid4()), "email": "Alice@example.org"}
            config["inbounds"][0]["settings"]["clients"] = [account]
            change = Path(td) / "users.json"
            change.write_text(json.dumps(config))
            api("adu", change)
            self.assertIn(b"Alice@example.org", api("inbounduser", "-tag=CDN1", "-email=alice@example.org"))
            api("rmu", "-tag=CDN1", "alice@example.org")
            count = json.loads(api("inboundusercount", "-tag=CDN1")).get("count", 0)
            self.assertEqual(int(count), 0)
            api("statsquery")

    def test_shutdown_with_keepalive(self):
        with server(configuration()) as (port, proc):
            with contextlib.closing(http.client.HTTPConnection(LOCAL, port, timeout=4)) as conn:
                conn.request("GET", "/unknown")
                reply = conn.getresponse()
                self.assertEqual(reply.status, 404)
                reply.read()
                self.assertIsNotNone(conn.sock)
                proc.terminate()
                self.assertEqual(conn.sock.recv(1), b"")
                self.assertEqual(proc.wait(timeout=4), 0)

    def test_packet_up(self):
        for placement, sid in [("header", str(uuid.uuid4())), ("cookie", "a" * 128)]:
            with self.subTest(placement=placement):
                self.transfer(placement, sid)

    def transfer(self, placement, sid):
        config = configuration(placement)
        user = uuid.uuid4()
        config["inbounds"][0]["settings"]["clients"] = [{"id": str(user)}]
        with listener() as target, server(config, SPEED_USER="25", SPEED_CHANNEL="500") as (port, _), \
                contextlib.ExitStack() as stack:
            def connect():
                return stack.enter_context(contextlib.closing(http.client.HTTPConnection(LOCAL, port, timeout=4)))

            path = "/xhttp?v=" + sid
            up, down = connect(), connect()

            def upload(index, data, status=200):
                wire = base64.urlsafe_b64encode(data).rstrip(b"=").decode()
                parts = list(enumerate(wire[i:i+4095] for i in range(0, len(wire), 4095)))
                if placement == "header":
                    fields = {f"Rand-{i}": part for i, part in reversed(parts)}
                else:
                    fields = {"Cookie": "; ".join(f"rand_{i}={part}" for i, part in reversed(parts))}
                up.request("GET", f"{path}&p={index}", headers=fields)
                reply = up.getresponse()
                self.assertEqual(reply.status, status)
                reply.read()

            # An out-of-order upload may arrive before the download or VLESS header.
            block = os.urandom(32768)
            upload(2, block)
            upload(2, block)
            upload(2, b"conflict", 409)
            down.request("GET", path)
            stream = down.getresponse()
            self.assertEqual(stream.status, 200)
            dest = target.getsockname()[1].to_bytes(2, "big") + b"\x01" + socket.inet_aton(LOCAL)
            upload(0, b"\0" + user.bytes + b"\0\x01" + dest + b"hello")
            upload(1, b"-")
            upload(3, b"!")
            with target.accept()[0] as peer:
                peer.settimeout(4)
                expected = b"hello-" + block + b"!"
                with peer.makefile("rb") as reader:
                    self.assertEqual(reader.read(len(expected)), expected)
                peer.sendall(block)
                self.assertEqual(stream.read(len(block) + 2), b"\0\0" + block)
            stream.close()


if __name__ == "__main__":
    unittest.main()
