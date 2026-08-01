#!/usr/bin/env python3
"""Verify the signed Rosetta 3.0 release manifest and artifact hashes."""

from __future__ import annotations

import base64
import hashlib
import json
from pathlib import Path

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey


def canonical(value: object) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()


def main() -> None:
    root = Path(__file__).resolve().parent
    signed = json.loads((root / "RELEASE_MANIFEST.json").read_text(encoding="utf-8"))
    public_key = Ed25519PublicKey.from_public_bytes(
        base64.b64decode(signed["public_key_base64"], validate=True)
    )
    try:
        public_key.verify(
            base64.b64decode(signed["signature_base64"], validate=True),
            canonical(signed["manifest"]),
        )
    except InvalidSignature as exc:
        raise SystemExit("release manifest signature is invalid") from exc
    errors: list[str] = []
    for item in signed["manifest"]["artifacts"]:
        path = root / item["path"]
        if not path.is_file():
            errors.append(f"missing: {item['path']}")
            continue
        digest = hashlib.sha256(path.read_bytes()).hexdigest()
        if digest != item["sha256"]:
            errors.append(f"hash mismatch: {item['path']}")
        if path.stat().st_size != item["size_bytes"]:
            errors.append(f"size mismatch: {item['path']}")
    if errors:
        raise SystemExit("\n".join(errors))
    print(
        f"Rosetta {signed['manifest']['version']} release verified: "
        f"{len(signed['manifest']['artifacts'])} artifacts, valid Ed25519 signature."
    )


if __name__ == "__main__":
    main()
