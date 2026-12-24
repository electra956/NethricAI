"""Local self-signed TLS certificate for private (loopback / internal) deployments.

Generated on this machine; no CA is contacted. Production deployments that face other
users should use a certificate from the organisation's PKI (``network.tls=provided``).
"""

from __future__ import annotations

import datetime as dt
import ipaddress
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

from nethric_ai.paths import restrict


def self_signed(tls_dir: Path, hostname: str, bind_address: str, days: int = 397) -> Path:
    tls_dir.mkdir(parents=True, exist_ok=True)
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, hostname),
                      x509.NameAttribute(NameOID.ORGANIZATION_NAME, "Nethric AI (local)")])
    sans: list[x509.GeneralName] = [x509.DNSName(hostname), x509.DNSName("localhost"),
                                    x509.IPAddress(ipaddress.ip_address("127.0.0.1"))]
    try:
        ip = ipaddress.ip_address(bind_address)
        if not ip.is_unspecified and str(ip) != "127.0.0.1":
            sans.append(x509.IPAddress(ip))
    except ValueError:
        pass
    now = dt.datetime.now(dt.timezone.utc)
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name)
            .public_key(key.public_key()).serial_number(x509.random_serial_number())
            .not_valid_before(now - dt.timedelta(minutes=5))
            .not_valid_after(now + dt.timedelta(days=days))
            .add_extension(x509.SubjectAlternativeName(sans), critical=False)
            .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
            .sign(key, hashes.SHA256()))
    key_path, cert_path = tls_dir / "privkey.pem", tls_dir / "fullchain.pem"
    key_path.write_bytes(key.private_bytes(serialization.Encoding.PEM,
                                           serialization.PrivateFormat.PKCS8,
                                           serialization.NoEncryption()))
    # The edge runs as non-root uid 101 inside its container and must read the key. The
    # mounted directory is world-readable, but the Nethric home above it is 0700, so other
    # local users cannot reach it on the host.
    restrict(key_path, 0o644)
    restrict(tls_dir, 0o755)
    cert_path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    return cert_path
