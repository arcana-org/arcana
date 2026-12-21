"""Exercise an opt-in test build of arcana-enrol against disposable localhost TLS."""

import base64
from collections import Counter
import hashlib
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import ssl
import stat
import subprocess
import sys
from tempfile import TemporaryDirectory
from threading import Thread


AGENT = {"client": "agent", "name": "synthetic-host", "host": "host.invalid", "port": 4312}
DEVICE = "/api/auth/device/"


def run(*args, **kwargs):
    return subprocess.run(args, capture_output=True, check=True, **kwargs).stdout


def pin(cert):
    return hashlib.sha256(run("openssl", "x509", "-in", cert, "-outform", "der")).digest()


class Fixture(BaseHTTPRequestHandler):
    def log_message(self, *_):
        pass

    def reply(self, code, body):
        encoded = json.dumps(body).encode()
        try:
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(encoded)))
            self.end_headers()
            self.wfile.write(encoded)
        except (BrokenPipeError, ConnectionResetError, ssl.SSLError):
            pass

    def refuse(self):
        self.server.errors += 1
        self.reply(400, {"error": "unexpected synthetic request"})

    def do_GET(self):
        if self.path != "/api/enrol" or self.headers.get("Authorization") is not None:
            self.refuse()
            return
        self.server.calls["ca"] += 1
        self.reply(200, {"ca": self.server.cert.read_text()})

    def do_POST(self):
        item = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        if self.headers.get("Authorization") is not None or self.headers.get("Cookie") is not None:
            self.refuse()
            return
        if self.path == DEVICE + "start" and item == AGENT:
            self.server.calls["start"] += 1
            self.reply(200, {"device_code": self.server.device, "user_code": "ABCD-EFGH",
                             "verification_uri": "/pair", "verification_uri_complete": "/pair?code=ABCD-EFGH",
                             "expires_in": 8, "interval": 1})
        elif self.path == DEVICE + "poll" and item == {"client": "agent", "device_code": self.server.device}:
            self.server.calls["poll"] += 1
            if self.server.mode == "denied":
                self.reply(400, {"error": "access_denied"})
            elif self.server.calls["poll"] == 1 and self.server.mode == "allow":
                self.reply(400, {"error": "authorization_pending"})
            else:
                self.reply(200, {"client": "agent", "enrol_token": self.server.token})
        elif self.path == "/api/enrol" and set(item) == {"token", "csr"} and item["token"] == self.server.token:
            self.server.calls["csr"] += 1
            request = self.server.directory / "request.pem"
            request.write_text(item["csr"])
            signed = run("openssl", "x509", "-req", "-in", request, "-CA", self.server.cert,
                         "-CAkey", self.server.key, "-set_serial", "1", "-days", "1").decode()
            if self.server.mode == "wrong-key":
                signed = self.server.cert.read_text()
            self.reply(200, {"certificate": signed, "ca": self.server.cert.read_text(),
                             "name": AGENT["name"], "host": AGENT["host"]})
        else:
            self.refuse()


def exercise(binary, directory, context, cert, key, mode, count):
    server = ThreadingHTTPServer(("127.0.0.1", 0), Fixture)
    server.socket = context.wrap_socket(server.socket, server_side=True)
    server.mode, server.calls, server.errors = mode, Counter(), 0
    server.device = f"{count:064x}"
    token_pin = bytes(32) if mode == "wrong-pin" else pin(cert)
    server.token = "arce1_" + base64.urlsafe_b64encode(bytes(32) + token_pin).decode().rstrip("=")
    server.directory, server.cert, server.key = directory, cert, key
    cert_dir = directory / mode
    thread = Thread(target=server.serve_forever, args=(0.05,), daemon=True)
    thread.start()
    authority = "127.0.0.1" if mode == "wrong-hostname" else "localhost"
    try:
        env = {**os.environ, "ARCANA_ENROL_TEST_CA": str(cert), "HTTPS_PROXY": "http://127.0.0.1:1",
               "SSL_NO_VERIFY_PEER": "1", "SSL_NO_VERIFY_HOSTNAME": "1"}
        command = [binary, "-P", "-d", cert_dir]
        options = ["-n", AGENT["name"], "-H", AGENT["host"], "-p", str(AGENT["port"])]
        origin = f"https://{authority}:{server.server_port}"
        if mode == "allow":
            for i in range(0, len(options), 2):
                args = command + options[:i] + options[i + 2:] + [origin]
                result = subprocess.run(args, env=env, capture_output=True, text=True, timeout=13)
                assert result.returncode == 2, (options[i], result)
                assert "usage:" in result.stderr and not result.stdout, result
                assert not server.calls and server.errors == 0
                assert not cert_dir.exists()
        result = subprocess.run(command + options + [origin],
                                env=env, capture_output=True, text=True, timeout=13)
        combined = result.stdout + result.stderr
        assert server.token not in combined and server.device not in combined
        assert server.errors == 0
        if mode == "allow":
            if result.returncode != 0:
                raise RuntimeError(combined)
            assert server.calls == Counter(start=1, poll=2, ca=1, csr=1), server.calls
            assert "ABCD-EFGH" in result.stdout and "host.invalid port 4312" in result.stdout
            assert stat.S_IMODE((cert_dir / "host.key").stat().st_mode) == 0o600
            assert (cert_dir / "ca.pem").read_bytes() == cert.read_bytes()
            assert run("openssl", "pkey", "-in", cert_dir / "host.key", "-pubout") == run(
                "openssl", "x509", "-in", cert_dir / "host.pem", "-noout", "-pubkey")
        else:
            assert result.returncode == 1, combined
            assert not cert_dir.exists() or not list(cert_dir.iterdir())
            expected, diagnostic = {
                "wrong-pin": (Counter(start=1, poll=1, ca=1), "the token was not sent"),
                "wrong-key": (Counter(start=1, poll=1, ca=1, csr=1), "does not match the generated key"),
                "denied": (Counter(start=1, poll=1), "was denied"),
                "wrong-hostname": (Counter(), "could not reach or verify"),
            }[mode]
            assert diagnostic in result.stderr, combined
            assert server.calls == expected, server.calls
    finally:
        server.shutdown()
        thread.join()
        server.server_close()


def main():
    with TemporaryDirectory(prefix="arcana-paired-enrol-") as temp:
        directory = Path(temp)
        key, cert = directory / "key.pem", directory / "ca.pem"
        run("openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1", "-subj", "/CN=localhost",
            "-addext", "subjectAltName=DNS:localhost", "-keyout", key, "-out", cert)
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(cert, key)
        for count, mode in enumerate(("allow", "wrong-pin", "wrong-key", "denied", "wrong-hostname"), 1):
            exercise(sys.argv[1], directory, context, cert, key, mode, count)
    print("Paired enrollment preserved TLS, CA pins and the generated key")


if __name__ == "__main__":
    main()
