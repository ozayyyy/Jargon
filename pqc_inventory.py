#!/usr/bin/env python3
"""pqc-inventory: read-only post-quantum crypto inventory scanner.

Scans a directory tree for cryptographic material in code, configs,
certificates, keys, Dockerfiles, CI configs and dependency manifests,
and reports what is classical, hybrid, post-quantum or deprecated,
so a team can see what needs migrating before the 2030 NIST deadline.

Read-only: it never writes to the scanned tree, never modifies files,
never uploads anything, uses no network and no telemetry. Standard
library only.

Usage:
  python3 pqc_inventory.py --path <dir>
  python3 pqc_inventory.py --path <dir> --json
  python3 pqc_inventory.py --path <dir> --csv-out results.csv
  python3 pqc_inventory.py --path <dir> --exclude node_modules --exclude venv

Exit codes: 0 means no high-severity findings, 1 means high-severity
findings are present, 2 means a usage error.
"""
import argparse
import csv
import fnmatch
import json
import os
import re
import subprocess
import sys
from collections import Counter
from pathlib import Path

# algorithm -> (classification, severity, explanation)
# Classification is one of: classical, hybrid, post-quantum,
# deprecated. Severity is one of: high, medium, low.
ALG_INFO = {
    "RSA": ("classical", "medium",
            "RSA is classical. It is not broken today, but Shor's "
            "algorithm on a quantum computer would break it. Plan "
            "migration to ML-KEM for key exchange and ML-DSA for "
            "signatures before 2030."),
    "RSA-512": ("deprecated", "high",
                "RSA below 2048 bits is already weak against classical "
                "attacks, and quantum attacks break it completely. "
                "Replace it now."),
    "RSA-1024": ("deprecated", "high",
                 "RSA below 2048 bits is already weak against classical "
                 "attacks, and quantum attacks break it completely. "
                 "Replace it now."),
    "RSA-2048": ("classical", "medium",
                 "RSA-2048 is classical. It is not broken today, but "
                 "Shor's algorithm on a quantum computer would break "
                 "it. Plan migration to ML-KEM for key exchange and "
                 "ML-DSA for signatures before 2030."),
    "RSA-3072": ("classical", "medium",
                 "RSA-3072 is classical. It is not broken today, but "
                 "Shor's algorithm on a quantum computer would break "
                 "it. Plan migration to ML-KEM for key exchange and "
                 "ML-DSA for signatures before 2030."),
    "RSA-4096": ("classical", "medium",
                 "RSA-4096 is classical. It is not broken today, but "
                 "Shor's algorithm on a quantum computer would break "
                 "it. Plan migration to ML-KEM for key exchange and "
                 "ML-DSA for signatures before 2030."),
    "RSA-8192": ("classical", "medium",
                 "RSA-8192 is classical. It is not broken today, but "
                 "Shor's algorithm on a quantum computer would break "
                 "it. Plan migration to ML-KEM for key exchange and "
                 "ML-DSA for signatures before 2030."),
    "ECDSA": ("classical", "medium",
              "ECDSA is classical. It is not broken today, but Shor's "
              "algorithm on a quantum computer would break it. Plan "
              "migration to ML-DSA for signatures before 2030."),
    "ECDH": ("classical", "medium",
             "ECDH and X25519 key exchange are classical. They are not "
             "broken today, but Shor's algorithm on a quantum computer "
             "would break them. Plan migration to hybrid "
             "X25519MLKEM768 before 2030."),
    "Ed25519": ("classical", "medium",
                "Ed25519 signatures are classical. Signatures carry no "
                "harvest-now-decrypt-later risk, but they become "
                "forgeable when a quantum computer arrives. Plan "
                "migration to ML-DSA before 2030."),
    "Ed448": ("classical", "medium",
              "Ed448 signatures are classical. Signatures carry no "
              "harvest-now-decrypt-later risk, but they become "
              "forgeable when a quantum computer arrives. Plan "
              "migration to ML-DSA before 2030."),
    "EdDSA": ("classical", "medium",
              "EdDSA signatures are classical. Signatures carry no "
              "harvest-now-decrypt-later risk, but they become "
              "forgeable when a quantum computer arrives. Plan "
              "migration to ML-DSA before 2030."),
    "DSA": ("deprecated", "high",
            "DSA is deprecated and weak. Replace it with ML-DSA."),
    "DH": ("classical", "medium",
           "Diffie-Hellman key exchange is classical. It is not broken "
           "today, but Shor's algorithm on a quantum computer would "
           "break it. Plan migration to ML-KEM before 2030."),
    "DH-group1": ("deprecated", "high",
                  "Diffie-Hellman group 1 uses a 1024-bit group, which "
                  "is already weak against classical attacks. Replace "
                  "it now, and plan migration to ML-KEM."),
    "AES-128": ("classical", "low",
                "AES-128 is symmetric, so Shor's algorithm does not "
                "apply. Grover's algorithm only halves its effective "
                "strength. Prefer AES-256 for data that must stay "
                "secret for decades."),
    "AES-192": ("classical", "low",
                "AES-192 is symmetric, so Shor's algorithm does not "
                "apply. Grover's algorithm only halves its effective "
                "strength. AES-256 is preferred for data that must stay "
                "secret for decades."),
    "AES-256": ("classical", "low",
                "AES-256 is symmetric, so Shor's algorithm does not "
                "apply. Grover's algorithm only halves its effective "
                "strength, leaving about 128 bits. Keep it."),
    "ChaCha20": ("classical", "low",
                 "ChaCha20 is symmetric, so Shor's algorithm does not "
                 "apply. Keep it."),
    "MD5": ("deprecated", "high",
            "MD5 is broken. Collisions are practical today, and it "
            "offers no quantum resistance. Replace it with SHA-256 or "
            "SHA-3 now."),
    "SHA-1": ("deprecated", "high",
              "SHA-1 is broken. Collisions are practical today, and it "
              "offers no quantum resistance. Replace it with SHA-256 "
              "or SHA-3 now."),
    "SHA-2": ("classical", "low",
              "SHA-2 is a hash, not public-key crypto, so Shor's "
              "algorithm does not apply. Keep it."),
    "SHA-3": ("classical", "low",
              "SHA-3 is a hash, not public-key crypto, so Shor's "
              "algorithm does not apply. Keep it."),
    "HMAC": ("classical", "low",
             "HMAC is symmetric, so Shor's algorithm does not apply. "
             "Keep it."),
    "ML-KEM": ("post-quantum", "low",
               "ML-KEM is post-quantum. Already migrated."),
    "ML-DSA": ("post-quantum", "low",
               "ML-DSA is post-quantum. Already migrated."),
    "SLH-DSA": ("post-quantum", "low",
                "SLH-DSA is post-quantum. Already migrated."),
    "X25519MLKEM768": ("hybrid", "low",
                       "X25519MLKEM768 is a hybrid key exchange: "
                       "classical X25519 plus post-quantum ML-KEM-768. "
                       "Already migrated."),
    "mlkem768x25519-sha256": ("hybrid", "low",
                              "mlkem768x25519-sha256 is a hybrid SSH key "
                              "exchange: classical X25519 plus "
                              "post-quantum ML-KEM-768. Already migrated."),
    "sntrup761x25519-sha256": ("hybrid", "low",
                               "sntrup761x25519-sha256 is a hybrid SSH "
                               "key exchange: classical X25519 plus "
                               "post-quantum Streamlined NTRU Prime. "
                               "Already migrated."),
    "TLS 1.0": ("deprecated", "high",
                "TLS 1.0 is deprecated and must not be used. Move to "
                "TLS 1.3 now."),
    "TLS 1.1": ("deprecated", "high",
                "TLS 1.1 is deprecated and must not be used. Move to "
                "TLS 1.3 now."),
    "TLS 1.2": ("classical", "medium",
                "TLS 1.2 is classical and current, but it cannot "
                "negotiate post-quantum groups. Move to TLS 1.3 with "
                "hybrid X25519MLKEM768."),
    "TLS 1.3": ("classical", "low",
                "TLS 1.3 is the current version. The version alone "
                "does not prove post-quantum protection, so check the "
                "negotiated group as well."),
    "SSLv3": ("deprecated", "high",
              "SSLv3 is broken and must not be used. Move to TLS 1.3 "
              "now."),
    "TLS-RSA": ("deprecated", "high",
                "RSA key transport in TLS has no forward secrecy and is "
                "classical. A recorded session can be decrypted later. "
                "Use ECDHE or hybrid X25519MLKEM768 instead."),
    "TLS-ECDHE": ("classical", "medium",
                  "ECDHE cipher suites are classical. They provide "
                  "forward secrecy, but Shor's algorithm on a quantum "
                  "computer would break them. Move to hybrid "
                  "X25519MLKEM768."),
    "TLS-AES": ("classical", "low",
                "TLS 1.3 AES cipher suites are symmetric. Keep them."),
    "SSH-group1": ("deprecated", "high",
                   "SSH Diffie-Hellman group 1 uses a 1024-bit group, "
                   "which is already weak against classical attacks. "
                   "Replace it now."),
    "SSH-group14": ("classical", "medium",
                    "SSH Diffie-Hellman group 14 is classical. Plan "
                    "migration to mlkem768x25519-sha256."),
    "SSH-group16": ("classical", "medium",
                    "SSH Diffie-Hellman group 16 is classical. Plan "
                    "migration to mlkem768x25519-sha256."),
    "SSH-group18": ("classical", "medium",
                    "SSH Diffie-Hellman group 18 is classical. Plan "
                    "migration to mlkem768x25519-sha256."),
    "SSH-curve25519": ("classical", "medium",
                       "curve25519 SSH key exchange is classical. Plan "
                       "migration to mlkem768x25519-sha256."),
    "SSH-ecdh": ("classical", "medium",
                 "ECDH SSH key exchange is classical. Plan migration "
                 "to mlkem768x25519-sha256."),
    "SSH-rsa": ("classical", "medium",
                "RSA SSH host and user keys are classical. Plan "
                "migration to ML-DSA or OpenSSH certificates."),
    "SSH-ed25519": ("classical", "medium",
                    "Ed25519 SSH keys are classical. Plan migration to "
                    "ML-DSA or OpenSSH certificates."),
    "SSH-ecdsa": ("classical", "medium",
                  "ECDSA SSH keys are classical. Plan migration to "
                  "ML-DSA or OpenSSH certificates."),
    "SSH-dss": ("deprecated", "high",
                "DSS SSH keys are deprecated and weak. Replace them "
                "now."),
    "crypto-library": ("classical", "medium",
                       "A dependency that provides cryptography. Check "
                       "which algorithms it uses and whether a "
                       "post-quantum version exists."),
    "crypto-library-pq": ("post-quantum", "low",
                          "A dependency that provides post-quantum "
                          "cryptography. Already migrated."),
}

# (regex, algorithm, kind) applied per line, in priority order.
# Matches are claimed by span, so a longer token such as
# X25519MLKEM768 is never also reported as plain X25519 or ML-KEM.
TEXT_PATTERNS = [
    (r"\bX25519MLKEM768\b", "X25519MLKEM768", "code-reference"),
    (r"\bmlkem768x25519-sha256\b", "mlkem768x25519-sha256", "code-reference"),
    (r"\bsntrup761x25519-sha256\b", "sntrup761x25519-sha256", "code-reference"),
    (r"\bML[ -]?KEM[ -]?(512|768|1024)?\b", "ML-KEM", "code-reference"),
    (r"\bML[ -]?DSA[ -]?(44|65|87)?\b", "ML-DSA", "code-reference"),
    (r"\bSLH-DSA[ -]?(128s|128f|192s|192f|256s|256f)?\b", "SLH-DSA", "code-reference"),
    # SSH-specific names run before the generic RSA/ECDSA patterns, so
    # "ssh-rsa" is reported as SSH-rsa and not as plain RSA.
    (r"\bcurve25519-sha256\b", "SSH-curve25519", "code-reference"),
    (r"\becdh-sha2-nistp(256|384|521)\b", "SSH-ecdh", "code-reference"),
    (r"\bssh-rsa\b|\brsa-sha2-(256|512)\b", "SSH-rsa", "code-reference"),
    (r"\bssh-ed25519\b|\bsk-ssh-ed25519\b", "SSH-ed25519", "code-reference"),
    (r"\becdsa-sha2-nistp(256|384|521)\b|\bsk-ecdsa-sha2-nistp256\b",
     "SSH-ecdsa", "code-reference"),
    (r"\bssh-dss\b", "SSH-dss", "code-reference"),
    (r"\b[Rr][Ss][Aa][ _\-:]?(512|1024|2048|3072|4096|8192)\b", None, "code-reference"),
    (r"\bRS256\b|\bRS384\b|\bRS512\b", "RSA", "code-reference"),
    (r"\b[Rr][Ss][Aa]\b", "RSA", "code-reference"),
    (r"\bECDSA\b|\bES256\b|\bES384\b|\bES512\b", "ECDSA", "code-reference"),
    (r"\b(P-256|P-384|P-521|secp256k1|secp384r1|prime256v1|secp256r1)\b",
     "ECDSA", "code-reference"),
    (r"\bECDH\b|\bX25519\b|\bcurve25519(?!-sha256)\b", "ECDH", "code-reference"),
    (r"\bEd25519\b", "Ed25519", "code-reference"),
    (r"\bEd448\b", "Ed448", "code-reference"),
    (r"\bEdDSA\b", "EdDSA", "code-reference"),
    (r"\bDSA\b", "DSA", "code-reference"),
    (r"\bdiffie-hellman-group1-sha1\b", "DH-group1", "code-reference"),
    (r"\bdiffie-hellman-group14-sha256\b", "DH", "code-reference"),
    (r"\bdiffie-hellman-group1[68]-sha512\b", "DH", "code-reference"),
    (r"\bDiffie[- ]Hellman\b|\bDH_generate\b|\bDHParameters\b", "DH", "code-reference"),
    (r"(?i:\bAES[ _\-]?256\b)", "AES-256", "code-reference"),
    (r"(?i:\bAES[ _\-]?192\b)", "AES-192", "code-reference"),
    (r"(?i:\bAES[ _\-]?128\b)", "AES-128", "code-reference"),
    (r"(?i:\bChaCha20-Poly1305\b|\bXChaCha20\b|\bChaCha20\b)",
     "ChaCha20", "code-reference"),
    (r"\bMD5\b|\bmd5\b", "MD5", "code-reference"),
    (r"(?i:\bSHA[ -]?1\b|\bSHA1\b)", "SHA-1", "code-reference"),
    (r"(?i:\bSHA[ -]?(224|256|384|512)\b|\bSHA256\b|\bSHA384\b|\bSHA512\b)",
     "SHA-2", "code-reference"),
    (r"(?i:\bSHA3[ -]?(224|256|384|512)\b|\bSHA-3\b)", "SHA-3", "code-reference"),
    (r"\bHS256\b|\bHS384\b|\bHS512\b", "HMAC", "code-reference"),
    (r"\bTLS[ _]?1\.0\b|\bTLSv1\.0\b|\bTLSv1(?!\.)\b", "TLS 1.0", "code-reference"),
    (r"\bTLS[ _]?1\.1\b|\bTLSv1\.1\b", "TLS 1.1", "code-reference"),
    (r"\bTLS[ _]?1\.2\b|\bTLSv1\.2\b", "TLS 1.2", "code-reference"),
    (r"\bTLS[ _]?1\.3\b|\bTLSv1\.3\b", "TLS 1.3", "code-reference"),
    (r"\bSSLv3\b|\bSSLv2\b", "SSLv3", "code-reference"),
    (r"\bTLS_RSA_WITH_\w+", "TLS-RSA", "code-reference"),
    (r"\bTLS_ECDHE_\w+", "TLS-ECDHE", "code-reference"),
    (r"\bTLS_AES_(128|256)_GCM_SHA(256|384)\b", "TLS-AES", "code-reference"),
    (r"\bdiffie-hellman-group-exchange-sha256\b", "DH", "code-reference"),
]

# Dependency names in manifests. Only applied to manifest files.
# (regex, algorithm, kind)
PQ_LIBS = ["pqcrypto", "liboqs", "oqs-provider", "open-quantum-safe",
           "ml-kem", "mlkem", "ml-dsa", "mldsa", "slh-dsa", "slhdsa"]
CLASSICAL_LIBS = [
    "cryptography", "pycryptodome", "pycrypto", "pyopenssl", "paramiko",
    "nacl", "bcrypt", "node-forge", "crypto-js", "tweetnacl", "elliptic",
    "jsrsasign", "noble-curves", "noble-hashes", "ring", "rustls",
    "openssl", "ed25519-dalek", "x25519-dalek", "rsa", "ecdsa",
    "bouncycastle", "bcprov", "conscrypt", "golang.org/x/crypto",
    "filippo.io/edwards25519", "cloudflare/circl", "ssh",
]
MANIFEST_FILES = {"requirements.txt", "package.json", "go.mod",
                  "Cargo.toml", "pom.xml", "Gemfile", "composer.json"}

DEFAULT_EXCLUDES = {".git", "__pycache__", "node_modules", ".venv",
                    "venv", "lib", "out", "target", "dist", "build",
                    "coverage", ".tox", ".mypy_cache", ".pytest_cache"}
MAX_FILE = 1_000_000
DER_EXTENSIONS = {".der", ".crt", ".cer"}


def alg_info(alg):
    """Return (classification, severity, explanation) for an algorithm."""
    if alg in ALG_INFO:
        return ALG_INFO[alg]
    return ("classical", "medium",
            "Classical crypto. Plan migration to a post-quantum "
            "alternative before 2030.")


def make_finding(path, line, alg, kind):
    classification, severity, explanation = alg_info(alg)
    return {"file": str(path), "line": line, "algorithm": alg,
            "classification": classification, "severity": severity,
            "kind": kind, "explanation": explanation}


def _run(cmd, timeout=10):
    try:
        r = subprocess.run(cmd, capture_output=True, text=True,
                           timeout=timeout)
        return r.stdout + r.stderr
    except Exception:
        return ""


def openssl_cert_info(path, der=False):
    """Best-effort cert info via openssl, without printing key material."""
    cmd = ["openssl", "x509", "-in", str(path), "-noout", "-text"]
    if der:
        cmd += ["-inform", "DER"]
    out = _run(cmd)
    info = {}
    m = re.search(r"Signature Algorithm: (\S+)", out)
    if m:
        info["sigalg"] = m.group(1)
    m = re.search(r"Not After : (.+)", out)
    if m:
        info["expiry"] = m.group(1).strip()
    return info


def cert_algorithm(sigalg):
    """Map a certificate signature algorithm name to our algorithm names."""
    s = sigalg.lower()
    if "mldsa" in s or "ml-dsa" in s:
        return "ML-DSA"
    if "slh-dsa" in s or "slhdsa" in s:
        return "SLH-DSA"
    if "sha1" in s:
        return "SHA-1"
    if "md5" in s:
        return "MD5"
    if "rsa" in s:
        return "RSA"
    if "ecdsa" in s:
        return "ECDSA"
    if "ed25519" in s:
        return "Ed25519"
    return None


def identify_key(path):
    """Identify a private key file. Returns (algorithm, detail)."""
    out = _run(["openssl", "pkey", "-in", str(path), "-noout", "-text"])
    m = re.search(r"Private-Key: \((\d+) bit", out)
    bits = int(m.group(1)) if m else None
    if "ED25519" in out:
        return "Ed25519", "OpenSSL reports an Ed25519 key"
    if "ED448" in out:
        return "Ed448", "OpenSSL reports an Ed448 key"
    if "EC" in out or "NIST CURVE" in out or "ASN1 OID" in out:
        return "ECDSA", "OpenSSL reports an EC key"
    if "RSA" in out or "modulus:" in out:
        if bits:
            return "RSA-%d" % bits, "OpenSSL reports an RSA key of %d bits" % bits
        return "RSA", "OpenSSL reports an RSA key"
    if "DSA" in out:
        return "DSA", "OpenSSL reports a DSA key"
    return None, "key type not identified"


def identify_openssh_key(path):
    out = _run(["ssh-keygen", "-l", "-f", str(path)], timeout=5)
    if "ED25519" in out:
        return "Ed25519"
    if "ED448" in out:
        return "Ed448"
    if "ECDSA" in out:
        return "ECDSA"
    if "RSA" in out:
        m = re.search(r"(\d+)", out)
        if m:
            return "RSA-%s" % m.group(1)
        return "RSA"
    if "DSA" in out:
        return "DSA"
    return None


def scan_text_lines(path, text, findings, is_manifest=False):
    """Scan decoded text line by line, recording line numbers."""
    keytype_map = {"ssh-rsa": "SSH-rsa",
                   "ecdsa-sha2-nistp256": "SSH-ecdsa",
                   "ecdsa-sha2-nistp384": "SSH-ecdsa",
                   "ecdsa-sha2-nistp521": "SSH-ecdsa",
                   "ssh-ed25519": "SSH-ed25519",
                   "sk-ssh-ed25519@openssh.com": "SSH-ed25519",
                   "ssh-dss": "SSH-dss"}
    for lineno, line in enumerate(text.splitlines(), start=1):
        claimed = []

        def overlaps(start, end):
            return any(start < e and end > s for s, e in claimed)

        # SSH public key lines (authorized_keys and .pub files) get the
        # public-key kind, not a generic code reference.
        stripped = line.strip()
        if stripped.startswith(tuple(keytype_map)):
            keytype = stripped.split()[0]
            alg = keytype_map.get(keytype)
            if alg:
                findings.append(make_finding(path, lineno, alg, "public-key"))
                claimed.append((line.index(keytype),
                                line.index(keytype) + len(keytype)))
        for pat, alg, kind in TEXT_PATTERNS:
            for m in re.finditer(pat, line):
                if overlaps(m.start(), m.end()):
                    continue
                claimed.append((m.start(), m.end()))
                resolved = alg
                if resolved is None:
                    # RSA with an explicit size, for example RSA-2048.
                    resolved = "RSA-%s" % m.group(1)
                findings.append(make_finding(path, lineno, resolved, kind))
        if is_manifest:
            scan_manifest_line(path, lineno, line, findings)


def scan_manifest_line(path, lineno, line, findings):
    """Report crypto-related dependencies in manifest files."""
    low = line.lower()
    for lib in PQ_LIBS:
        if lib in low:
            findings.append(make_finding(path, lineno, "crypto-library-pq",
                                         "dependency"))
            return
    for lib in CLASSICAL_LIBS:
        if lib in low:
            findings.append(make_finding(path, lineno, "crypto-library",
                                         "dependency"))
            return


def scan_file(path, findings):
    try:
        data = path.read_bytes()
    except Exception:
        return
    if len(data) > MAX_FILE:
        return
    # DER-encoded certificate: binary, so text scan does not apply.
    if path.suffix.lower() in DER_EXTENSIONS and b"\x00" in data[:4096]:
        info = openssl_cert_info(path, der=True)
        sig = info.get("sigalg")
        if sig:
            alg = cert_algorithm(sig)
            if alg:
                f = make_finding(path, 1, alg, "certificate")
                f["explanation"] = ("Certificate signed with %s. %s"
                                    % (sig, f["explanation"]))
                if info.get("expiry"):
                    f["explanation"] += " Expires %s." % info["expiry"]
                findings.append(f)
        return
    if b"\x00" in data[:4096]:
        return
    try:
        text = data.decode("utf-8", errors="ignore")
    except Exception:
        return
    lines = text.splitlines()
    begin_line = {}
    for i, line in enumerate(lines, start=1):
        for marker in ("BEGIN EC PRIVATE KEY", "BEGIN RSA PRIVATE KEY",
                       "BEGIN PRIVATE KEY", "BEGIN OPENSSH PRIVATE KEY",
                       "BEGIN CERTIFICATE", "BEGIN DSA PRIVATE KEY"):
            if marker in line:
                begin_line[marker] = i
    if "BEGIN EC PRIVATE KEY" in begin_line:
        findings.append(make_finding(path, begin_line["BEGIN EC PRIVATE KEY"],
                                     "ECDSA", "private-key"))
    if "BEGIN RSA PRIVATE KEY" in begin_line:
        alg, detail = identify_key(path)
        if alg is None:
            alg, detail = "RSA", "RSA PEM private key"
        findings.append(make_finding(path, begin_line["BEGIN RSA PRIVATE KEY"],
                                     alg, "private-key"))
    if "BEGIN DSA PRIVATE KEY" in begin_line:
        findings.append(make_finding(path, begin_line["BEGIN DSA PRIVATE KEY"],
                                     "DSA", "private-key"))
    if "BEGIN PRIVATE KEY" in begin_line:
        alg, detail = identify_key(path)
        if alg is None:
            alg, detail = "?", "PKCS#8 private key, type not identified"
        if alg != "?":
            findings.append(make_finding(
                path, begin_line["BEGIN PRIVATE KEY"], alg, "private-key"))
    if "BEGIN OPENSSH PRIVATE KEY" in begin_line:
        alg = identify_openssh_key(path)
        if alg:
            findings.append(make_finding(
                path, begin_line["BEGIN OPENSSH PRIVATE KEY"], alg,
                "private-key"))
    if "BEGIN CERTIFICATE" in begin_line:
        info = openssl_cert_info(path)
        sig = info.get("sigalg", "?")
        alg = cert_algorithm(sig) if sig != "?" else None
        if alg:
            f = make_finding(path, begin_line["BEGIN CERTIFICATE"], alg,
                             "certificate")
            f["explanation"] = ("Certificate signed with %s. %s"
                                % (sig, f["explanation"]))
            if info.get("expiry"):
                f["explanation"] += " Expires %s." % info["expiry"]
            findings.append(f)
    is_manifest = path.name in MANIFEST_FILES
    scan_text_lines(path, text, findings, is_manifest=is_manifest)


def scan_tree(root, findings, excludes):
    root = Path(root)
    if root.is_file():
        scan_file(root, findings)
        return
    skip = set(DEFAULT_EXCLUDES) | set(excludes)
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames
                       if d not in skip
                       and not any(fnmatch.fnmatch(d, pat) for pat in skip)]
        for fn in filenames:
            if fn in skip or any(fnmatch.fnmatch(fn, pat) for pat in skip):
                continue
            scan_file(Path(dirpath) / fn, findings)


def dedup(findings):
    seen, uniq = set(), []
    for f in findings:
        key = (f["file"], f["line"], f["algorithm"], f["kind"])
        if key not in seen:
            seen.add(key)
            uniq.append(f)
    return uniq


SEVERITY_ORDER = {"high": 0, "medium": 1, "low": 2}


def build_report(target, findings):
    findings = sorted(findings,
                      key=lambda f: (SEVERITY_ORDER.get(f["severity"], 3),
                                     f["file"], f["line"]))
    by_class = Counter(f["classification"] for f in findings)
    by_sev = Counter(f["severity"] for f in findings)
    priorities = [f for f in findings if f["severity"] == "high"]
    priorities += [f for f in findings if f["severity"] == "medium"]
    summary = {
        "target": target,
        "total": len(findings),
        "by_classification": dict(sorted(by_class.items())),
        "by_severity": dict(sorted(by_sev.items())),
        "top_priorities": [
            {"file": f["file"], "line": f["line"],
             "algorithm": f["algorithm"], "severity": f["severity"],
             "explanation": f["explanation"]} for f in priorities
        ],
    }
    return {"summary": summary, "findings": findings}


def print_report(report):
    summary = report["summary"]
    findings = report["findings"]
    print("Crypto inventory: %s" % summary["target"])
    print("Findings: %d" % summary["total"])
    print()
    if not findings:
        print("No cryptographic material found.")
        return
    print("%-8s %-28s %-12s %s" % ("SEVERITY", "ALGORITHM", "KIND", "LOCATION"))
    for f in findings:
        print("%-8s %-28s %-12s %s:%d"
              % (f["severity"], f["algorithm"], f["kind"], f["file"], f["line"]))
        print("         %s" % f["explanation"])
    print()
    print("Summary by classification:")
    for name, count in sorted(summary["by_classification"].items()):
        print("  %s: %d" % (name, count))
    print()
    print("Summary by severity:")
    for name, count in sorted(summary["by_severity"].items()):
        print("  %s: %d" % (name, count))
    print()
    print("Top migration priorities (weak first):")
    if not summary["top_priorities"]:
        print("  None. No high or medium severity findings.")
    for i, p in enumerate(summary["top_priorities"], start=1):
        print("  %d. %s:%d %s (%s)"
              % (i, p["file"], p["line"], p["algorithm"], p["severity"]))
        print("     %s" % p["explanation"])


def main(argv=None):
    ap = argparse.ArgumentParser(
        prog="pqc_inventory.py",
        description="Read-only inventory of cryptographic material in a "
                    "directory tree. Reports what is classical, hybrid, "
                    "post-quantum or deprecated, so a team can see what "
                    "needs migrating before the 2030 NIST deadline.")
    ap.add_argument("path", nargs="?", default=None,
                    help="directory or file to scan (default: current "
                         "directory)")
    ap.add_argument("--path", dest="path_flag", default=None,
                    help="directory or file to scan (default: current "
                         "directory)")
    ap.add_argument("--json", action="store_true",
                    help="print the report as JSON")
    ap.add_argument("--csv-out", default=None, metavar="FILE",
                    help="also write findings to a CSV file")
    ap.add_argument("--exclude", action="append", default=[],
                    metavar="NAME",
                    help="directory or file name to skip, repeatable "
                         "(default skips .git, node_modules, venv and "
                         "other build output)")
    args = ap.parse_args(argv)

    target = args.path_flag or args.path or "."
    if not os.path.exists(target):
        print("error: path does not exist: %s" % target, file=sys.stderr)
        return 2

    findings = []
    scan_tree(target, findings, args.exclude)
    report = build_report(target, dedup(findings))

    if args.csv_out:
        with open(args.csv_out, "w", newline="", encoding="utf-8") as fh:
            w = csv.writer(fh)
            w.writerow(["file", "line", "algorithm", "classification",
                        "severity", "kind", "explanation"])
            for f in report["findings"]:
                w.writerow([f["file"], f["line"], f["algorithm"],
                            f["classification"], f["severity"], f["kind"],
                            f["explanation"]])
    if args.json:
        print(json.dumps(report, indent=2))
    else:
        print_report(report)

    return 1 if report["summary"]["by_severity"].get("high", 0) else 0


if __name__ == "__main__":
    sys.exit(main())
