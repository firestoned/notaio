# Copyright (c) 2026 Erick Bourgeois, notaio
# SPDX-License-Identifier: Apache-2.0
"""Seed the cargo-fuzz corpora from the conformance vectors (ADR-0046).

    fuzz_seeds.py <conformance dir> <corpus dir>

Without seeds libFuzzer starts from nothing and makes inputs of at most 4 KiB, less than one
hybrid envelope, so it would never get past the first checks. Writes one directory per target:

    verify_envelope         each vector's envelope, as JSON
    verify_signed_payload   each payload that is one, behind a byte that picks its type
    jcs_canonicalize        each payload, as JSON
    floor_file              a floor file as `FileFloor` writes it, and an empty one

A file is named by the hash of its content, as libFuzzer names its own, so a run adds nothing twice.
"""

import base64
import binascii
import hashlib
import json
import pathlib
import sys

VECTOR_FILES = ("vectors.json", "hybrid-vectors.json", "audience-vectors.json")
FLOOR_SCHEMA = "sandbox.firestoned.io/floor/v1"
FLOORS = (
    {"schema": FLOOR_SCHEMA, "entries": {}},
    {
        "schema": FLOOR_SCHEMA,
        "entries": {
            "default/policy": {"uid": "u", "version": 7, "issuedAt": "2027-01-15T08:00:00Z"}
        },
    },
)


def payload_of(envelope: object) -> bytes | None:
    """The envelope's decoded payload, or None when a vector's envelope is broken on purpose."""
    if not isinstance(envelope, dict) or not isinstance(envelope.get("payload"), str):
        return None
    try:
        return base64.b64decode(envelope["payload"], validate=True)
    except (binascii.Error, ValueError):
        return None


def seeds(files: list[dict]) -> dict[str, set[bytes]]:
    out: dict[str, set[bytes]] = {
        "verify_envelope": set(),
        "verify_signed_payload": set(),
        "jcs_canonicalize": set(),
        "floor_file": {json.dumps(f).encode() for f in FLOORS},
    }
    for doc in files:
        for vector in doc["vectors"]:
            envelope = vector["envelope"]
            text = envelope if isinstance(envelope, str) else json.dumps(envelope)
            out["verify_envelope"].add(text.encode())
            payload = payload_of(envelope)
            if payload is None:
                continue
            out["jcs_canonicalize"].add(payload)
            out["verify_signed_payload"].update({b"\x00" + payload, b"\x01" + payload})
    return out


def main() -> int:
    if len(sys.argv) != 3:
        print(__doc__, file=sys.stderr)
        return 2
    source, corpus = pathlib.Path(sys.argv[1]), pathlib.Path(sys.argv[2])
    docs = [json.loads((source / f).read_text(encoding="utf-8")) for f in VECTOR_FILES]
    for target, inputs in seeds(docs).items():
        directory = corpus / target
        directory.mkdir(parents=True, exist_ok=True)
        for data in inputs:
            (directory / hashlib.sha1(data, usedforsecurity=False).hexdigest()).write_bytes(data)
        print(f"fuzz-seeds: {target}: {len(inputs)}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
