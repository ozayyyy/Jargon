# PQC Inventory Scanner

A read-only scanner that finds cryptographic material in code,
configs and files and reports what is classical, hybrid,
post-quantum or deprecated, so a team can see what needs migrating
before the 2030 NIST deadline.

## What it does

Point it at a directory and it scans source code, config files,
certificates (PEM and DER), private and public keys, Dockerfiles, CI
configs and dependency manifests (`requirements.txt`, `package.json`,
`go.mod`, `Cargo.toml`, `pom.xml`).

For each finding it reports the file, line, algorithm,
classification (classical, hybrid, post-quantum or deprecated),
severity and a plain one-line explanation of why it matters for
migration.

It detects RSA (with key size), ECDSA and ECDH (with curve),
Ed25519 and Ed448, DSA, Diffie-Hellman, AES, ChaCha20, SHA-1,
SHA-2, SHA-3, MD5, ML-KEM, ML-DSA, SLH-DSA, hybrid
X25519MLKEM768 and `mlkem768x25519-sha256`, TLS versions and cipher
suites, and SSH key exchange and host key algorithms.

## Run

```
python3 pqc_inventory.py --path <directory>
python3 pqc_inventory.py --path <directory> --json
python3 pqc_inventory.py --path <directory> --csv-out results.csv
python3 pqc_inventory.py --path <directory> --exclude node_modules --exclude venv
```

The scanned path defaults to the current directory. `--exclude`
takes a directory or file name to skip and can be repeated.
`.git`, `node_modules`, `venv` and other build output are skipped
by default.

## Exit codes

- `0`, no high-severity findings.
- `1`, high-severity findings are present.
- `2`, usage error, for example a path that does not exist.

## Severity

- High, weak or deprecated crypto that should be replaced now:
  MD5, SHA-1, RSA below 2048 bits, DSA, TLS 1.0 and 1.1, SSLv3,
  RSA key transport in TLS, and Diffie-Hellman group 1.
- Medium, classical crypto that needs a migration plan: RSA,
  ECDSA, ECDH, Ed25519, TLS 1.2, and classical SSH key exchange
  and host keys.
- Low, post-quantum or hybrid crypto that is already migrated, and
  symmetric crypto (AES, ChaCha20, SHA-2, SHA-3) that quantum
  computers do not break in the same way.

## Output

The human-readable report lists every finding with its file, line
and explanation, then a summary with counts by classification and
by severity, then the top migration priorities, weak first.

`--json` prints the same report as JSON, with the summary and the
full finding list. `--csv-out` writes the findings to a CSV file
with columns for file, line, algorithm, classification, severity,
kind and explanation.

## What it does not do

- It never writes to the scanned tree, never modifies files, never
  uploads anything, uses no network and no telemetry.
- It never prints private key material. Output contains algorithm
  names, file paths and public-key fingerprints only.
- A code reference is a mention, not proof the algorithm is actually
  used at runtime. Treat it as a lead to check, not a finding.
- It does not scan a live server or network endpoint. It reads
  files on disk only.
- It does not decide whether an old key is unused. Check before
  deleting anything it flags.

## Tests

```
python3 -m unittest discover -s tests
```

Tests use only generated fixture files in temporary directories.
They never read your real home directory and never contact a real
service.

## Requirements

Python 3.8 or newer. Standard library only, no packages to install.
`openssl` and `ssh-keygen` are used when available to identify
certificates and private keys, but the scanner works without them
for code and config references.
