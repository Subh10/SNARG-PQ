#!/usr/bin/env python3
"""Cross-check pinned NIST ML-KEM-768 vectors using an independent OpenSSL build."""
import json
import pathlib
import subprocess
import sys
import tempfile

ROOT = pathlib.Path(__file__).resolve().parents[1]
VECTORS = ROOT / "crates/snarg-pq-core/tests/vectors"


def decode(value):
    return bytes.fromhex(value)


def run_case(executable, mode, files):
    subprocess.run([str(executable), mode, *map(str, files)], check=True,
                   stdout=subprocess.DEVNULL)


def main():
    if len(sys.argv) != 2:
        raise SystemExit("usage: run_openssl_ml_kem_vectors.py HARNESS")
    harness = pathlib.Path(sys.argv[1]).resolve()
    encap = json.loads((VECTORS / "ml_kem_768_encapsulation_fips203.json").read_text())
    decap = json.loads((VECTORS / "ml_kem_768_decapsulation_fips203.json").read_text())
    assert encap["revision"] == decap["revision"] == "FIPS203"
    assert encap["parameterSet"] == decap["parameterSet"] == "ML-KEM-768"
    assert len(encap["tests"]) == 25 and len(decap["tests"]) == 10

    with tempfile.TemporaryDirectory(prefix="snarg-pq-interop-") as temp:
        work = pathlib.Path(temp)
        for index, vector in enumerate(encap["tests"]):
            ek, m = work / "ek", work / "m"
            ct, ss = work / "ct", work / "ss"
            ek.write_bytes(decode(vector["ek"]))
            m.write_bytes(decode(vector["m"]))
            run_case(harness, "encap", [ek, m, ct, ss])
            assert ct.read_bytes() == decode(vector["c"]), f"OpenSSL encap ciphertext mismatch at tcId {vector['tcId']}"
            assert ss.read_bytes() == decode(vector["k"]), f"OpenSSL encap shared-secret mismatch at tcId {vector['tcId']}"

        for vector in decap["tests"]:
            dk, ct, ss = work / "dk", work / "ct", work / "ss"
            dk.write_bytes(decode(vector["dk"]))
            ct.write_bytes(decode(vector["c"]))
            run_case(harness, "decap", [dk, ct, ss])
            assert ss.read_bytes() == decode(vector["k"]), f"OpenSSL decap shared-secret mismatch at tcId {vector['tcId']}"

    print("OpenSSL ML-KEM-768 interoperability passed: 25 encapsulation + 10 decapsulation vectors.")


if __name__ == "__main__":
    main()
