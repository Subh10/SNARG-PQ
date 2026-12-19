#!/usr/bin/env python3
"""Create deterministic, bounded seed corpora for AEGIS-PQ fuzz targets."""

from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
CORPUS = ROOT / "corpus"
MAX_INPUTS = {
    "aead_open": 4126,
    "aead_roundtrip": 4126,
    "hkdf_inputs": 4096,
    "ml_kem_decapsulate": 1088,
}


def write_seed(target: str, name: str, data: bytes) -> None:
    if target not in MAX_INPUTS:
        raise ValueError(f"unknown fuzz target: {target}")
    if len(data) > MAX_INPUTS[target]:
        raise ValueError(
            f"{target}/{name} seed is {len(data)} bytes; "
            f"campaign maximum is {MAX_INPUTS[target]}"
        )
    directory = CORPUS / target
    directory.mkdir(parents=True, exist_ok=True)
    (directory / name).write_bytes(data)


def aead_input(aad: bytes, payload: bytes) -> bytes:
    if len(aad) > 4096:
        raise ValueError("AAD seed exceeds 4096-byte target bound")
    return bytes(12) + len(aad).to_bytes(2, "little") + aad + payload


def main() -> None:
    # Arbitrary-input target: include empty/truncated authentication data and
    # a full-bound AAD case with a tag-sized ciphertext suffix.
    write_seed("aead_open", "empty", aead_input(b"", b""))
    write_seed("aead_open", "short-ciphertext", aead_input(b"aad!", b"\xff" * 15))
    write_seed(
        "aead_open",
        "max-aad-and-tag",
        aead_input(bytes([0xA5]) * 4096, bytes([0x5A]) * 16),
    )

    # Success-path target: plaintext is the trailing payload, sealed and then
    # opened under the same freshly derived key in each fuzz iteration.
    write_seed("aead_roundtrip", "empty", aead_input(b"", b""))
    write_seed("aead_roundtrip", "small-message", aead_input(b"aad!", b"hello"))
    write_seed(
        "aead_roundtrip",
        "max-aad",
        aead_input(bytes([0x3C]) * 4096, b"boundary"),
    )

    # HKDF target splits each input into salt and context halves.
    write_seed("hkdf_inputs", "empty", b"")
    write_seed("hkdf_inputs", "minimum-nonempty-context", b"\x00")
    write_seed("hkdf_inputs", "max-valid-halves", bytes([0x11]) * 2048)
    write_seed("hkdf_inputs", "over-limit-halves", bytes([0x22]) * 2050)
    write_seed("hkdf_inputs", "maximum-fuzz-input", bytes([0x33]) * 4096)

    # Fixed-size typed ciphertext target: short input is zero-padded; full
    # length seeds vary contents but never pretend to fuzz a wire parser.
    write_seed("ml_kem_decapsulate", "empty", b"")
    write_seed("ml_kem_decapsulate", "short", bytes(range(32)))
    write_seed("ml_kem_decapsulate", "all-zero-fixed-size", bytes(1088))
    write_seed(
        "ml_kem_decapsulate",
        "patterned-fixed-size",
        bytes(index % 256 for index in range(1088)),
    )


if __name__ == "__main__":
    main()
