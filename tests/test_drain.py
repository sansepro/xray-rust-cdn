"""Loopback regression for independent packet-up GETs outliving the download."""

import base64
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack, closing
import http.client
import socket
import time
import unittest
import uuid

from test_server import LOCAL, configuration, listener, server


class UploadDrainTests(unittest.TestCase):
    def test_paced_upload_survives_download_close(self):
        config = configuration()
        inbound = config["inbounds"][0]
        user = uuid.uuid4()
        inbound["settings"]["clients"] = [{"id": str(user)}]
        inbound["streamSettings"]["xhttpSettings"]["extra"]["scMaxBufferedPosts"] = 16
        with listener() as target, server(config, SPEED_USER="8") as (port, _), ExitStack() as stack:
            def connect():
                return stack.enter_context(closing(http.client.HTTPConnection(LOCAL, port, timeout=8)))

            def send(path, seq, data):
                wire = base64.urlsafe_b64encode(data).rstrip(b"=").decode()
                headers = {f"Rand-{i // 4096}": wire[i:i+4096] for i in range(0, len(wire), 4096)}
                conn = connect()
                conn.request("GET", f"{path}&p={seq}", headers=headers)
                return conn

            def check(conn):
                with conn.getresponse() as response:
                    self.assertEqual(response.status, 200)
                    response.read()

            dest = target.getsockname()[1].to_bytes(2, "big") + b"\x01" + socket.inet_aton(LOCAL)
            sessions = []
            for index in range(2):
                path = "/xhttp?v=" + str(uuid.uuid4())
                down = connect()
                down.request("GET", path)
                stream = stack.enter_context(down.getresponse())
                self.assertEqual(stream.status, 200)
                check(send(path, 0, b"\0" + user.bytes + b"\0\x01" + dest + b"X"))
                peer = stack.enter_context(target.accept()[0])
                peer.settimeout(8)
                reader = stack.enter_context(peer.makefile("rb"))
                self.assertEqual(reader.read(1), b"X")
                packets = [bytes([index, i]) * 16384 for i in range(40)]
                sessions.append((path, down, stream, reader, packets))

            # The two connections share one UUID and need >2.5 seconds at 8 Mbps.
            # Close both download streams with pending, deliberately reordered GETs.
            start = time.monotonic()
            pending = [send(path, (i ^ 1) + 1, packets[i ^ 1])
                       for i in range(40) for path, _, _, _, packets in sessions]
            for _, down, stream, _, _ in sessions:
                stream.close()
                down.close()
            with ThreadPoolExecutor(max_workers=2) as pool:
                results = []
                for _, _, _, reader, packets in sessions:
                    payload = b"".join(packets)
                    results.append((pool.submit(reader.read, len(payload)), payload))
                for conn in pending:
                    check(conn)
                for result, payload in results:
                    actual = result.result(timeout=8)
                    self.assertEqual(len(actual), len(payload))
                    self.assertTrue(actual == payload, "reordered or corrupted upload")
            self.assertGreater(time.monotonic() - start, 2.2)
