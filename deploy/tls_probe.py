"""Exercise Uvicorn TLS on loopback with a test-only local CA and isolated storage."""

from __future__ import annotations

import datetime as dt
import ipaddress
import json
import os
from pathlib import Path
import socket
import ssl
import subprocess
import sys
import tempfile
import time
from urllib.error import URLError
from urllib.request import urlopen

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID


def main() -> None:
    """Verify the served HTTPS response against the ephemeral certificate."""
    with tempfile.TemporaryDirectory(prefix="xeye-tls-") as directory:
        scratch = Path(directory)
        key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "X-Eye loopback TLS probe")])
        now = dt.datetime.now(dt.timezone.utc)
        cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key())
                .serial_number(x509.random_serial_number()).not_valid_before(now - dt.timedelta(minutes=5))
                .not_valid_after(now + dt.timedelta(minutes=30))
                .add_extension(x509.SubjectAlternativeName([x509.IPAddress(ipaddress.ip_address("127.0.0.1"))]), False)
                .sign(key, hashes.SHA256()))
        certificate, private = scratch / "cert.pem", scratch / "key.pem"
        certificate.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
        private.write_bytes(key.private_bytes(serialization.Encoding.PEM,
                                              serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
        private.chmod(0o600)
        with socket.socket() as candidate:
            candidate.bind(("127.0.0.1", 0))
            port = candidate.getsockname()[1]
        env = dict(os.environ, XEYE_DATA_DIR=str(scratch / "data"), XEYE_PUBLIC_DIR=str(scratch / "public"),
                   XEYE_GRAPH_DSN="", XEYE_RESEARCH_LIVE="0")
        with subprocess.Popen(
            [sys.executable, "-B", "-m", "uvicorn", "xeye.api:app", "--host", "127.0.0.1",
             "--port", str(port), "--ssl-keyfile", str(private), "--ssl-certfile", str(certificate)],
            env=env, stdout=subprocess.DEVNULL,
        ) as server:
            try:
                trust = ssl.create_default_context(cafile=str(certificate))
                for _ in range(60):
                    if server.poll() is not None:
                        raise RuntimeError("TLS probe server exited")
                    try:
                        with urlopen(f"https://127.0.0.1:{port}/api/health", context=trust, timeout=2) as response:
                            data = json.load(response)
                            assert data["version"] == "7.0.0" and data["status"] == "ok"
                            assert response.headers["X-Content-Type-Options"] == "nosniff"
                            print(json.dumps({"verified_https": True, **data}))
                            break
                    except (OSError, URLError):
                        time.sleep(.25)
                else:
                    raise RuntimeError("TLS probe timed out")
            finally:
                server.terminate()


if __name__ == "__main__":
    main()
