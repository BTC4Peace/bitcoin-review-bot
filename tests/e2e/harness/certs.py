"""TLS certificate generation helpers for local HTTPS mock servers."""

from __future__ import annotations

import os
import shutil
import ssl
import subprocess
from dataclasses import dataclass
from pathlib import Path

_WINDOWS_OPENSSL_CANDIDATES = (
    Path(r"C:\Program Files\Git\ucrt64\bin\openssl.exe"),
    Path(r"C:\Program Files\Git\mingw64\bin\openssl.exe"),
)


@dataclass(frozen=True)
class CertBundle:
    cert_pem: Path
    key_pem: Path


def find_openssl() -> Path:
    """Locate a working openssl binary, avoiding MSYS2 Git\\usr\\bin\\openssl.exe on Windows."""
    if os.name == "nt":
        for candidate in _WINDOWS_OPENSSL_CANDIDATES:
            if candidate.is_file():
                return candidate
        which_path = shutil.which("openssl")
        if which_path:
            resolved = Path(which_path)
            if "usr\\bin\\openssl.exe" not in str(resolved).lower():
                return resolved
    else:
        which_path = shutil.which("openssl")
        if which_path:
            return Path(which_path)
    raise FileNotFoundError(
        "No working openssl executable found (expected ucrt64/mingw64 openssl on Windows or openssl on POSIX)."
    )


def generate_localhost_cert(out_dir: Path, *, days: int = 7) -> CertBundle:
    """Generate a self-signed X.509 v3 RSA-2048 cert for localhost and 127.0.0.1."""
    out_dir = Path(out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    cert_pem = out_dir / "cert.pem"
    key_pem = out_dir / "key.pem"
    cnf_path = out_dir / "openssl_san.cnf"

    cnf_content = (
        "[req]\n"
        "default_bits = 2048\n"
        "prompt = no\n"
        "default_md = sha256\n"
        "distinguished_name = dn\n"
        "x509_extensions = v3_ext\n"
        "\n"
        "[dn]\n"
        "CN = localhost\n"
        "\n"
        "[v3_ext]\n"
        "basicConstraints = critical,CA:TRUE\n"
        "keyUsage = critical,digitalSignature,keyEncipherment,keyCertSign\n"
        "extendedKeyUsage = serverAuth\n"
        "subjectAltName = @alt_names\n"
        "\n"
        "[alt_names]\n"
        "DNS.1 = localhost\n"
        "IP.1 = 127.0.0.1\n"
    )
    cnf_path.write_text(cnf_content, encoding="utf-8")

    openssl_bin = find_openssl()
    proc = subprocess.run(
        [
            str(openssl_bin),
            "req",
            "-x509",
            "-newkey",
            "rsa:2048",
            "-nodes",
            "-keyout",
            str(key_pem),
            "-out",
            str(cert_pem),
            "-days",
            str(days),
            "-config",
            str(cnf_path),
        ],
        capture_output=True,
        encoding="utf-8",
        errors="replace",
        timeout=30,
        check=False,
    )
    if proc.returncode != 0 or not cert_pem.is_file() or not key_pem.is_file():
        raise RuntimeError(
            f"openssl failed (rc={proc.returncode}): stdout={proc.stdout!r} stderr={proc.stderr!r}"
        )
    return CertBundle(cert_pem=cert_pem.resolve(), key_pem=key_pem.resolve())


def build_server_ssl_context(bundle: CertBundle) -> ssl.SSLContext:
    """Build a TLS server SSLContext from a CertBundle."""
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(certfile=str(bundle.cert_pem), keyfile=str(bundle.key_pem))
    return ctx


def build_client_ssl_context(bundle: CertBundle) -> ssl.SSLContext:
    """Build a TLS client SSLContext trusting the given CertBundle."""
    return ssl.create_default_context(cafile=str(bundle.cert_pem))
