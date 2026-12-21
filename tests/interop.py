"""Optional end-to-end TLS/HTTP2 test with the official Go client."""

import hashlib
import json
import os
from pathlib import Path
import socket
import ssl
import subprocess
import tempfile
import time
import unittest
import uuid

from test_server import LOCAL, ROOT, configuration, listener, server


class GoClientTests(unittest.TestCase):
    def test_tls(self):
        for placement in ("header", "cookie"):
            with self.subTest(placement=placement), tempfile.TemporaryDirectory() as td:
                self.transfer(placement, Path(td))

    def transfer(self, placement, tmp):
        cert, key = tmp / "cert.pem", tmp / "key.pem"
        subprocess.run(
            ["openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt",
             "ec_paramgen_curve:prime256v1", "-nodes", "-days", "1",
             "-subj", "/CN=cdn.example.com", "-addext", "subjectAltName=DNS:cdn.example.com",
             "-keyout", key, "-out", cert],
            check=True, stderr=subprocess.DEVNULL, timeout=10,
        )
        user = str(uuid.uuid4())
        config = configuration(placement)
        inbound = config["inbounds"][0]
        inbound["settings"]["clients"] = [{"id": user}]
        inbound["streamSettings"].update(security="tls", tlsSettings={
            "certificates": [{"certificateFile": str(cert), "keyFile": str(key)}],
            "alpn": ["h2"],
        })
        client = json.loads((ROOT / "deploy/client.json").read_text())
        outbound = client["outbounds"][0]
        out = outbound["settings"]["vnext"][0]
        out.update(address=LOCAL, port=inbound["port"])
        out["users"][0]["id"] = user
        stream = outbound["streamSettings"]
        stream["xhttpSettings"]["extra"]["uplinkDataPlacement"] = placement
        der = ssl.PEM_cert_to_DER_cert(cert.read_text())
        stream["tlsSettings"]["pinnedPeerCertSha256"] = hashlib.sha256(der).hexdigest()

        with server(config), listener() as target:
            with listener() as reservation:
                port = reservation.getsockname()[1]
            client["inbounds"][0]["port"] = port
            path = tmp / "client.json"
            path.write_text(json.dumps(client))
            with subprocess.Popen([os.environ["GO_XRAY"], "run", "-c", path], cwd=tmp) as proc:
                try:
                    for _ in range(300):
                        self.assertIsNone(proc.poll())
                        try:
                            sock = socket.create_connection((LOCAL, port), timeout=5)
                            break
                        except OSError:
                            time.sleep(0.01)
                    else:
                        self.fail("SOCKS listener did not start")
                    with sock, sock.makefile("rb") as reader:
                        sock.sendall(b"\x05\x01\x00")
                        self.assertEqual(reader.read(2), b"\x05\x00")
                        dest = socket.inet_aton(LOCAL) + target.getsockname()[1].to_bytes(2, "big")
                        sock.sendall(b"\x05\x01\x00\x01" + dest)
                        self.assertEqual(reader.read(10)[:2], b"\x05\x00")
                        payload = os.urandom(96 * 1024)
                        sock.sendall(payload)
                        with target.accept()[0] as peer:
                            peer.settimeout(5)
                            with peer.makefile("rb") as remote:
                                self.assertEqual(remote.read(len(payload)), payload)
                            peer.sendall(payload)
                            self.assertEqual(reader.read(len(payload)), payload)
                finally:
                    proc.terminate()
                    try:
                        proc.wait(timeout=4)
                    except subprocess.TimeoutExpired:
                        proc.kill()
                        raise


if __name__ == "__main__":
    unittest.main()
