"""Tests for pqc_inventory.py.

All fixtures are generated in temporary directories. Nothing here
reads a real home directory or contacts a real service.
"""
import csv
import io
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import pqc_inventory as inv

OPENSSL = shutil.which("openssl")
SSH_KEYGEN = shutil.which("ssh-keygen")


def write(root, name, text):
    p = Path(root) / name
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(text)
    return p


def scan(root, **kwargs):
    findings = []
    inv.scan_tree(root, findings, kwargs.get("excludes", []))
    return inv.dedup(findings)


def by_alg(findings):
    out = {}
    for f in findings:
        out.setdefault(f["algorithm"], []).append(f)
    return out


class DetectorTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)

    def tearDown(self):
        self.tmp.cleanup()

    def test_rsa_sized_and_generic(self):
        write(self.root, "a.py", "key = RSA-2048\nkey2 = RSA\n")
        found = by_alg(scan(self.root))
        self.assertIn("RSA-2048", found)
        self.assertIn("RSA", found)
        self.assertEqual(found["RSA-2048"][0]["severity"], "medium")
        self.assertEqual(found["RSA-2048"][0]["classification"], "classical")
        self.assertEqual(found["RSA-2048"][0]["line"], 1)

    def test_rsa_weak_sizes_are_high(self):
        write(self.root, "a.py", "RSA-1024\nRSA-512\n")
        found = by_alg(scan(self.root))
        self.assertEqual(found["RSA-1024"][0]["severity"], "high")
        self.assertEqual(found["RSA-1024"][0]["classification"], "deprecated")
        self.assertEqual(found["RSA-512"][0]["severity"], "high")

    def test_ecdsa_and_curves(self):
        write(self.root, "a.py", "sig = ECDSA\ncurve = P-256\ncurve2 = secp256k1\n")
        found = by_alg(scan(self.root))
        self.assertIn("ECDSA", found)
        self.assertEqual(len(found["ECDSA"]), 3)
        self.assertEqual(found["ECDSA"][0]["severity"], "medium")

    def test_ecdh_and_x25519(self):
        write(self.root, "a.py", "kex = ECDH\nshared = X25519\n")
        found = by_alg(scan(self.root))
        self.assertIn("ECDH", found)
        self.assertEqual(len(found["ECDH"]), 2)

    def test_ed25519_ed448_eddsa(self):
        write(self.root, "a.py", "Ed25519\nEd448\nEdDSA\n")
        found = by_alg(scan(self.root))
        self.assertIn("Ed25519", found)
        self.assertIn("Ed448", found)
        self.assertIn("EdDSA", found)
        self.assertEqual(found["Ed25519"][0]["severity"], "medium")

    def test_dsa_and_dh(self):
        write(self.root, "a.py", "DSA\nDiffie-Hellman\ndiffie-hellman-group1-sha1\n")
        found = by_alg(scan(self.root))
        self.assertEqual(found["DSA"][0]["severity"], "high")
        self.assertIn("DH", found)
        self.assertEqual(found["DH-group1"][0]["severity"], "high")

    def test_symmetric_and_hashes(self):
        write(self.root, "a.py",
              "AES-256\nAES-128\nChaCha20\nMD5\nSHA-1\nSHA-256\nSHA3-256\n")
        found = by_alg(scan(self.root))
        self.assertEqual(found["AES-256"][0]["severity"], "low")
        self.assertEqual(found["AES-128"][0]["severity"], "low")
        self.assertEqual(found["ChaCha20"][0]["severity"], "low")
        self.assertEqual(found["MD5"][0]["severity"], "high")
        self.assertEqual(found["SHA-1"][0]["severity"], "high")
        self.assertEqual(found["SHA-2"][0]["severity"], "low")
        self.assertEqual(found["SHA-3"][0]["severity"], "low")

    def test_post_quantum(self):
        write(self.root, "a.py", "ML-KEM-768\nML-DSA-65\nSLH-DSA-128s\n")
        found = by_alg(scan(self.root))
        for alg in ("ML-KEM", "ML-DSA", "SLH-DSA"):
            self.assertIn(alg, found)
            self.assertEqual(found[alg][0]["classification"], "post-quantum")
            self.assertEqual(found[alg][0]["severity"], "low")

    def test_hybrid_no_double_count(self):
        write(self.root, "a.py", "group = X25519MLKEM768\n")
        found = by_alg(scan(self.root))
        self.assertIn("X25519MLKEM768", found)
        self.assertEqual(found["X25519MLKEM768"][0]["classification"], "hybrid")
        self.assertNotIn("ECDH", found)
        self.assertNotIn("ML-KEM", found)

    def test_ssh_hybrid_kex(self):
        write(self.root, "sshd_config",
              "KexAlgorithms mlkem768x25519-sha256,sntrup761x25519-sha256\n")
        found = by_alg(scan(self.root))
        self.assertEqual(found["mlkem768x25519-sha256"][0]["classification"],
                         "hybrid")
        self.assertEqual(found["sntrup761x25519-sha256"][0]["classification"],
                         "hybrid")

    def test_tls_versions(self):
        write(self.root, "a.py",
              "TLS 1.0\nTLS 1.1\nTLS 1.2\nTLS 1.3\nSSLv3\nTLSv1.2\n")
        found = by_alg(scan(self.root))
        self.assertEqual(found["TLS 1.0"][0]["severity"], "high")
        self.assertEqual(found["TLS 1.1"][0]["severity"], "high")
        self.assertEqual(found["TLS 1.2"][0]["severity"], "medium")
        self.assertEqual(found["TLS 1.3"][0]["severity"], "low")
        self.assertEqual(found["SSLv3"][0]["severity"], "high")
        # TLSv1.2 must not also be reported as TLS 1.0.
        self.assertEqual(len(found["TLS 1.0"]), 1)
        self.assertEqual(len(found["TLS 1.2"]), 2)

    def test_cipher_suites(self):
        write(self.root, "a.py",
              "TLS_RSA_WITH_AES_256_GCM_SHA384\n"
              "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384\n"
              "TLS_AES_256_GCM_SHA384\n")
        found = by_alg(scan(self.root))
        self.assertEqual(found["TLS-RSA"][0]["severity"], "high")
        self.assertEqual(found["TLS-ECDHE"][0]["severity"], "medium")
        self.assertEqual(found["TLS-AES"][0]["severity"], "low")

    def test_ssh_kex_algorithms(self):
        write(self.root, "sshd_config",
              "KexAlgorithms diffie-hellman-group1-sha1,"
              "diffie-hellman-group14-sha256,curve25519-sha256\n"
              "HostKeyAlgorithms ssh-rsa,ssh-ed25519,ssh-dss\n")
        found = by_alg(scan(self.root))
        self.assertEqual(found["DH-group1"][0]["severity"], "high")
        self.assertEqual(found["DH"][0]["severity"], "medium")
        self.assertEqual(found["SSH-curve25519"][0]["severity"], "medium")
        self.assertEqual(found["SSH-rsa"][0]["severity"], "medium")
        self.assertEqual(found["SSH-ed25519"][0]["severity"], "medium")
        self.assertEqual(found["SSH-dss"][0]["severity"], "high")

    def test_public_key_lines(self):
        write(self.root, "authorized_keys",
              "ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAABAQ test@example\n"
              "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAA test@example\n")
        found = by_alg(scan(self.root))
        self.assertEqual(found["SSH-rsa"][0]["kind"], "public-key")
        self.assertEqual(found["SSH-ed25519"][0]["kind"], "public-key")
        self.assertEqual(found["SSH-rsa"][0]["line"], 1)
        self.assertEqual(found["SSH-ed25519"][0]["line"], 2)

    def test_dockerfile_and_ci(self):
        write(self.root, "Dockerfile",
              "FROM ubuntu:22.04\nRUN apt-get install -y openssl\n"
              "ENV TLS_VERSION=TLS 1.2\n")
        write(self.root, ".github/workflows/ci.yml",
              "run: openssl req -x509 -newkey rsa:2048\n")
        found = by_alg(scan(self.root))
        self.assertIn("TLS 1.2", found)
        self.assertIn("RSA-2048", found)

    def test_manifests(self):
        write(self.root, "requirements.txt",
              "cryptography==42.0.0\npqcrypto==0.1.0\n")
        write(self.root, "package.json",
              '{"dependencies": {"node-forge": "^1.3.0"}}')
        write(self.root, "go.mod",
              "require golang.org/x/crypto v0.20.0\n")
        write(self.root, "Cargo.toml",
              '[dependencies]\nring = "0.17"\npqcrypto = "0.1"\n')
        write(self.root, "pom.xml",
              "<artifactId>bcprov-jdk18on</artifactId>\n")
        found = by_alg(scan(self.root))
        self.assertIn("crypto-library", found)
        self.assertIn("crypto-library-pq", found)
        self.assertEqual(found["crypto-library"][0]["kind"], "dependency")
        self.assertEqual(found["crypto-library-pq"][0]["classification"],
                         "post-quantum")

    def test_manifest_patterns_only_in_manifests(self):
        write(self.root, "app.py", "import cryptography\n")
        found = by_alg(scan(self.root))
        self.assertNotIn("crypto-library", found)

    def test_lowercase_code_mentions(self):
        write(self.root, "a.py",
              "hashlib.sha256(data)\nhashlib.sha1(data)\n"
              "cipher = 'aes-256-gcm'\nchacha = 'chacha20-poly1305'\n")
        found = by_alg(scan(self.root))
        self.assertIn("SHA-2", found)
        self.assertIn("SHA-1", found)
        self.assertIn("AES-256", found)
        self.assertIn("ChaCha20", found)

    def test_jwt_algorithms(self):
        write(self.root, "a.py", "alg = RS256\nalg2 = ES256\nalg3 = HS256\n")
        found = by_alg(scan(self.root))
        self.assertIn("RSA", found)
        self.assertIn("ECDSA", found)
        self.assertEqual(found["HMAC"][0]["severity"], "low")

    def test_line_numbers_recorded(self):
        write(self.root, "a.py", "x = 1\n# RSA-2048 here\ny = 2\n")
        found = scan(self.root)
        self.assertEqual(len(found), 1)
        self.assertEqual(found[0]["line"], 2)
        self.assertEqual(found[0]["file"], str(self.root / "a.py"))

    def test_every_finding_has_required_fields(self):
        write(self.root, "a.py", "RSA-2048\nMD5\nML-KEM-768\n")
        for f in scan(self.root):
            for field in ("file", "line", "algorithm", "classification",
                          "severity", "kind", "explanation"):
                self.assertIn(field, f)
            self.assertIn(f["classification"],
                          ("classical", "hybrid", "post-quantum", "deprecated"))
            self.assertIn(f["severity"], ("high", "medium", "low"))
            self.assertTrue(f["explanation"])

    @unittest.skipUnless(OPENSSL, "openssl not available")
    def test_rsa_private_key(self):
        key = self.root / "id_rsa.pem"
        subprocess.run(["openssl", "genpkey", "-algorithm", "RSA",
                        "-pkeyopt", "rsa_keygen_bits:2048",
                        "-out", str(key)], check=True, capture_output=True)
        found = by_alg(scan(self.root))
        self.assertIn("RSA-2048", found)
        self.assertEqual(found["RSA-2048"][0]["kind"], "private-key")

    @unittest.skipUnless(OPENSSL, "openssl not available")
    def test_weak_rsa_private_key(self):
        key = self.root / "id_rsa.pem"
        subprocess.run(["openssl", "genpkey", "-algorithm", "RSA",
                        "-pkeyopt", "rsa_keygen_bits:1024",
                        "-out", str(key)], check=True, capture_output=True)
        found = by_alg(scan(self.root))
        self.assertIn("RSA-1024", found)
        self.assertEqual(found["RSA-1024"][0]["severity"], "high")

    @unittest.skipUnless(OPENSSL, "openssl not available")
    def test_certificate_rsa(self):
        subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048",
                        "-keyout", str(self.root / "key.pem"),
                        "-out", str(self.root / "cert.pem"),
                        "-days", "365", "-nodes", "-subj", "/CN=test"],
                       check=True, capture_output=True)
        found = by_alg(scan(self.root))
        certs = [f for f in found.get("RSA", [])
                 if f["kind"] == "certificate"]
        self.assertEqual(len(certs), 1)
        self.assertIn("sha256WithRSAEncryption", certs[0]["explanation"])

    @unittest.skipUnless(OPENSSL, "openssl not available")
    def test_certificate_ecdsa(self):
        subprocess.run(["openssl", "req", "-x509", "-newkey", "ec",
                        "-pkeyopt", "ec_paramgen_curve:P-256",
                        "-keyout", str(self.root / "key.pem"),
                        "-out", str(self.root / "cert.pem"),
                        "-days", "365", "-nodes", "-subj", "/CN=test"],
                       check=True, capture_output=True)
        found = by_alg(scan(self.root))
        certs = [f for f in found.get("ECDSA", [])
                 if f["kind"] == "certificate"]
        self.assertEqual(len(certs), 1)

    @unittest.skipUnless(SSH_KEYGEN, "ssh-keygen not available")
    def test_openssh_ed25519_key(self):
        subprocess.run(["ssh-keygen", "-t", "ed25519", "-f",
                        str(self.root / "id_ed25519"), "-N", ""],
                       check=True, capture_output=True)
        found = by_alg(scan(self.root))
        self.assertIn("Ed25519", found)
        kinds = {f["kind"] for f in found["Ed25519"]}
        self.assertIn("private-key", kinds)
        self.assertIn("SSH-ed25519", found)
        pub_kinds = {f["kind"] for f in found["SSH-ed25519"]}
        self.assertIn("public-key", pub_kinds)


class OutputTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        write(self.root, "a.py", "MD5\nRSA-2048\nML-KEM-768\n")

    def tearDown(self):
        self.tmp.cleanup()

    def _run(self, *args):
        cmd = [sys.executable,
               str(Path(__file__).resolve().parent.parent / "pqc_inventory.py")]
        return subprocess.run(cmd + list(args), capture_output=True,
                              text=True)

    def test_json_output(self):
        r = self._run("--path", str(self.root), "--json")
        self.assertEqual(r.returncode, 1)  # MD5 is high
        data = json.loads(r.stdout)
        self.assertEqual(data["summary"]["total"], 3)
        self.assertEqual(data["summary"]["by_severity"]["high"], 1)
        self.assertEqual(data["summary"]["by_classification"]["deprecated"], 1)
        self.assertEqual(data["summary"]["by_classification"]["post-quantum"], 1)
        self.assertEqual(data["summary"]["top_priorities"][0]["algorithm"], "MD5")
        algs = {f["algorithm"] for f in data["findings"]}
        self.assertEqual(algs, {"MD5", "RSA-2048", "ML-KEM"})

    def test_csv_output(self):
        csv_path = self.root / "out.csv"
        r = self._run("--path", str(self.root), "--csv-out", str(csv_path))
        self.assertEqual(r.returncode, 1)
        with open(csv_path, newline="") as fh:
            rows = list(csv.DictReader(fh))
        self.assertEqual(len(rows), 3)
        self.assertEqual(rows[0]["algorithm"], "MD5")
        self.assertEqual(rows[0]["severity"], "high")
        for col in ("file", "line", "algorithm", "classification",
                    "severity", "kind", "explanation"):
            self.assertIn(col, rows[0])

    def test_human_output(self):
        r = self._run("--path", str(self.root))
        self.assertEqual(r.returncode, 1)
        self.assertIn("Crypto inventory:", r.stdout)
        self.assertIn("Summary by classification:", r.stdout)
        self.assertIn("Top migration priorities", r.stdout)
        self.assertIn("MD5", r.stdout)

    def test_exit_code_zero_without_high(self):
        write(self.root, "clean.py", "ML-KEM-768\nAES-256\n")
        r = self._run("--path", str(self.root / "clean.py"), "--json")
        self.assertEqual(r.returncode, 0)
        data = json.loads(r.stdout)
        self.assertEqual(data["summary"]["by_severity"], {"low": 2})

    def test_exit_code_two_missing_path(self):
        r = self._run("--path", str(self.root / "no-such-dir"))
        self.assertEqual(r.returncode, 2)
        self.assertIn("does not exist", r.stderr)

    def test_exclude_flag(self):
        vendored = self.root / "vendor"
        vendored.mkdir()
        write(vendored, "bad.py", "MD5\n")
        r = self._run("--path", str(self.root), "--json",
                      "--exclude", "vendor")
        data = json.loads(r.stdout)
        algs = {f["algorithm"] for f in data["findings"]}
        self.assertNotIn("MD5", [f["algorithm"] for f in data["findings"]
                                 if "vendor" in f["file"]])
        self.assertIn("MD5", algs)  # the root MD5 is still found

    def test_default_excludes(self):
        node = self.root / "node_modules"
        node.mkdir()
        write(node, "bad.js", "MD5\n")
        r = self._run("--path", str(self.root), "--json")
        data = json.loads(r.stdout)
        files = [f["file"] for f in data["findings"]]
        self.assertFalse(any("node_modules" in f for f in files))

    def test_exclude_repeatable(self):
        for d in ("a", "b"):
            p = self.root / d
            p.mkdir()
            write(p, "bad.py", "MD5\n")
        r = self._run("--path", str(self.root), "--json",
                      "--exclude", "a", "--exclude", "b")
        data = json.loads(r.stdout)
        self.assertFalse(any("/a/" in f["file"] or "/b/" in f["file"]
                             for f in data["findings"]))

    def test_positional_path_still_works(self):
        r = self._run(str(self.root), "--json")
        data = json.loads(r.stdout)
        self.assertEqual(data["summary"]["total"], 3)

    def test_empty_directory(self):
        empty = self.root / "empty"
        empty.mkdir()
        r = self._run("--path", str(empty), "--json")
        self.assertEqual(r.returncode, 0)
        data = json.loads(r.stdout)
        self.assertEqual(data["summary"]["total"], 0)
        self.assertEqual(data["findings"], [])


if __name__ == "__main__":
    unittest.main()
