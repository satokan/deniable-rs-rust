"""Local Python <-> pure Rust cross-check for FalconRS and MayoRS-RESOLVED."""
import hashlib
import json
from pathlib import Path
import subprocess
import sys
import tempfile

sys.path.insert(0, str(Path(__file__).resolve().parent))

import falconrs as F
import falconrs_sign as FS
import mayors as M
from make_vectors import ShakeDrbg

ROOT = Path(__file__).resolve().parent
RUST = ROOT / "rust/target/release/deniable-rs-check"


def rust(*args):
    return subprocess.check_output([str(RUST), *args], text=True).strip()


def pk_to_h(pk):
    assert len(pk) == 897 and pk[0] == 9
    bits = int.from_bytes(pk[1:], "big")
    return [(bits >> (14 * (511 - i))) & 0x3fff for i in range(512)]


def check_vectors(name, command):
    v = json.loads((ROOT / "vectors" / name).read_text())
    keys = [k["pk"] for k in v["keys"]]
    counts = {}
    for kind, want in (("valid", "1"), ("invalid", "0")):
        for item in v[kind]:
            a, b = item["ring_order"]
            got = rust(command, keys[a], keys[b], item["msg"], item["sig"])
            assert got == want, (name, kind, item.get("reason"), got)
        counts[kind] = len(v[kind])
    return counts


def check_mayo():
    v = json.loads((ROOT / "vectors/mayors.json").read_text())
    p = M.params(M.RESOLVED)
    keys = []
    for item in v["keys"]:
        pk_hex, sk_hex = rust("mayo-keygen", item["seed"]).split()
        assert pk_hex == item["pk"]
        pk = M.DecodePublicKey(p, bytes.fromhex(pk_hex))
        assert pk != M.FAIL
        keys.append((pk, sk_hex))
    py_to_rust = rust_to_py = 0
    for idx in range(10):
        signer = idx % 2
        other = 1 - signer
        ring = [keys[0][0], keys[1][0]]
        msg = hashlib.sha256(f"mayo message {idx}".encode()).digest()
        seed = hashlib.sha256(f"mayo signing seed {idx}".encode()).digest()
        # Python signs, Rust verifies.
        _, py_sk = M.KeyGen(M.RESOLVED, ShakeDrbg(bytes.fromhex(v["keys"][signer]["seed"])))
        py_sig = M.EncodeSignature(*M.Sign(py_sk, msg, ring, M.RESOLVED, ShakeDrbg(seed)))
        assert rust("mayo-verify", v["keys"][0]["pk"], v["keys"][1]["pk"], msg.hex(), py_sig.hex()) == "1"
        py_to_rust += 1
        # Rust signs independently from the secret seed, Python verifies.
        rust_sig = bytes.fromhex(rust("mayo-sign", keys[signer][1], v["keys"][other]["pk"], msg.hex(), seed.hex()))
        assert M.VerifyEncoded(ring, msg, rust_sig, M.RESOLVED) == M.VALID
        assert rust_sig == py_sig
        assert M.VerifyEncoded(ring, msg + b"!", rust_sig, M.RESOLVED) == M.INVALID
        rust_to_py += 1
    return py_to_rust, rust_to_py


def check_falcon():
    keys = []
    for idx in range(2):
        key = json.loads(rust("falcon-ref-keygen", f"{idx + 1:02x}" * 32))
        _, h = FS.FalconKeygenFromPolys(key["f"], key["g"], key["F"], key["G"])
        assert key["pk"] == F.encode_public_key(h).hex()
        keys.append((key, h))
    rust_to_py = 0
    with tempfile.TemporaryDirectory() as tmp:
        keyfiles = [Path(tmp) / f"falcon-key-{i}.json" for i in range(2)]
        for path, (key, _) in zip(keyfiles, keys):
            path.write_text(json.dumps(key))
        for idx in range(10):
            signer = idx % 2
            other = 1 - signer
            msg = hashlib.sha256(f"falcon message {idx}".encode()).digest()
            seed = hashlib.sha256(f"falcon signing seed {idx}".encode()).digest()
            sig = bytes.fromhex(rust("falcon-ref-sign", str(keyfiles[signer]), keys[other][0]["pk"], msg.hex(), seed.hex()))
            assert F.verify_encoded([keys[0][1], keys[1][1]], msg, sig) == F.VALID
            assert F.verify_encoded([keys[0][1], keys[1][1]], msg + b"!", sig) == F.INVALID
            rust_to_py += 1
    py_keys = [FS.KeyGen() for _ in range(2)]
    py_to_rust = 0
    for idx in range(4):
        signer = idx % 2
        msg = hashlib.sha256(f"python falcon message {idx}".encode()).digest()
        seed = hashlib.sha256(f"python falcon seed {idx}".encode()).digest()
        ring = [py_keys[0][0], py_keys[1][0]]
        sig = FS.Sign(py_keys[signer][1], msg, ring, randombytes=ShakeDrbg(seed), encode=True)
        pk0, pk1 = (F.encode_public_key(h).hex() for h in ring)
        assert rust("falcon-verify", pk0, pk1, msg.hex(), sig.hex()) == "1"
        assert rust("falcon-verify", pk0, pk1, (msg + b"!").hex(), sig.hex()) == "0"
        py_to_rust += 1
    return py_to_rust, rust_to_py


if __name__ == "__main__":
    assert RUST.exists()
    print("FalconRS Python vectors -> Rust:", check_vectors("falconrs.json", "falcon-verify"))
    print("MayoRS Python vectors -> Rust:", check_vectors("mayors.json", "mayo-verify"))
    a, b = check_mayo()
    print(f"MayoRS fresh signatures: Python -> Rust {a}/10, Rust -> Python {b}/10")
    a, b = check_falcon()
    print(f"FalconRS fresh signatures: Python -> Rust {a}/4, pure Rust -> Python {b}/10")
