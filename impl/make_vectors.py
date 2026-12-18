"""T5: test vectors for FalconRS and MayoRS (JSON), and a replay check.

Randomness: every random draw of Sign (and of MayoRS.KeyGen) comes from ShakeDrbg(seed), the
SHAKE256 output stream of the vector's 32-octet seed. The I-D defines no deterministic mode; this
DRBG exists only so that the vectors can be replayed.

FalconRS keys: vendor ntru_gen draws from os.urandom, so each key is stored as (f, g, F, G); the
secret key is rebuilt with falconrs_sign.FalconKeygenFromPolys. Signing reuses the float FFT of
vendor/falcon.py, so replay assumes IEEE-754 double arithmetic.

MayoRS vectors use mayors.RESOLVED (our choices after stops S1-S5): NOT interoperable.

Usage:
  impl/.venv/bin/python -I impl/make_vectors.py generate   # writes impl/vectors/*.json
  impl/.venv/bin/python -I impl/make_vectors.py check      # replays and checks them
"""
import hashlib
import json
import os
import sys

import numpy as np

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import falconrs as rs  # noqa: E402
import falconrs_sign as S  # noqa: E402
import mayors as M  # noqa: E402

OUT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "vectors")


class ShakeDrbg:
    def __init__(self, seed):
        self.xof = hashlib.shake_256(seed)
        self.pos = 0
        self.buf = b""

    def __call__(self, k):
        need = self.pos + k
        if need > len(self.buf):
            self.buf = self.xof.digest(max(need, 2 * len(self.buf), 1 << 16))
        out = self.buf[self.pos:need]
        self.pos = need
        return out


def seed_for(label):
    return hashlib.sha256(b"draft-hashimoto-cfrg-deniable-sigs test vector " + label.encode()).digest()


def hexpoly(p):
    return [int(x) for x in p]


# ---------------- FalconRS ----------------
def falcon_generate():
    keys = [S.KeyGenWithPolys() for _ in range(2)]
    out = {"scheme": "FalconRS", "draft": "draft-hashimoto-cfrg-deniable-sigs-00",
           "drbg": "SHAKE256(seed) output stream; every random octet of Sign is read from it in order",
           "keys": [], "valid": [], "invalid": []}
    for h, _rsk, (f, g, F, G) in keys:
        out["keys"].append({"f": hexpoly(f), "g": hexpoly(g), "F": hexpoly(F), "G": hexpoly(G),
                            "h": hexpoly(h), "pk": rs.encode_public_key(h).hex()})
    msgs = [b"", b"abc", b"FalconRS test vector", bytes(range(200))]
    for idx, msg in enumerate(msgs):
        signer = idx % 2
        order = (0, 1) if idx < 2 else (1, 0)
        seed = seed_for(f"falconrs {idx}")
        h, rsk, _ = keys[signer]
        ring = (keys[order[0]][0], keys[order[1]][0])
        enc = S.Sign(rsk, msg, ring, randombytes=ShakeDrbg(seed), encode=True)
        out["valid"].append({"signer": signer, "ring_order": list(order), "msg": msg.hex(),
                             "seed": seed.hex(), "sig": enc.hex()})
    base = bytes.fromhex(out["valid"][1]["sig"])
    msg1 = bytes.fromhex(out["valid"][1]["msg"])
    neg = [
        ("altered message", msg1 + b"!", base),
        ("header 0x3a", msg1, b"\x3a" + base[1:]),
        ("length 1287", msg1, base[:-1]),
        ("nonzero trailing octet", msg1, base[:-1] + b"\x01"),
        ("flipped salt bit", msg1, base[:1] + bytes([base[1] ^ 1]) + base[2:]),
    ]
    for why, msg, sig in neg:
        out["invalid"].append({"reason": why, "ring_order": [0, 1], "msg": msg.hex(), "sig": sig.hex()})
    return out


def falcon_check(v):
    ok = True
    hs = []
    for kk in v["keys"]:
        sk, h = S.FalconKeygenFromPolys(kk["f"], kk["g"], kk["F"], kk["G"])
        ok &= h == kk["h"] and rs.encode_public_key(h).hex() == kk["pk"]
        hs.append((h, (h, sk)))
    for e in v["valid"]:
        ring = (hs[e["ring_order"][0]][0], hs[e["ring_order"][1]][0])
        msg = bytes.fromhex(e["msg"])
        sig = S.Sign(hs[e["signer"]][1], msg, ring, randombytes=ShakeDrbg(bytes.fromhex(e["seed"])), encode=True)
        ok &= sig.hex() == e["sig"]
        ok &= rs.verify_encoded(ring, msg, bytes.fromhex(e["sig"])) == rs.VALID
        ok &= rs.verify_encoded((ring[1], ring[0]), msg, bytes.fromhex(e["sig"])) == rs.VALID
    for e in v["invalid"]:
        ring = (hs[e["ring_order"][0]][0], hs[e["ring_order"][1]][0])
        ok &= rs.verify_encoded(ring, bytes.fromhex(e["msg"]), bytes.fromhex(e["sig"])) == rs.INVALID
    return ok


# ---------------- MayoRS ----------------
def mayo_generate():
    var = M.RESOLVED
    out = {"scheme": "MayoRS", "draft": "draft-hashimoto-cfrg-deniable-sigs-00",
           "warning": "Uses choices made after stops S1-S5 (tasks/todo.md); not interoperable with any other "
                      "implementation: pk_seed_bytes=16, sk_seed_bytes=24, f(z)=z^69+13z^2+2z+1 (F16 ints), "
                      "contiguous nibble packing, encoding chosen by tuple form",
           "drbg": "SHAKE256(seed) output stream; KeyGen and Sign read their random octets from it in order",
           "keys": [], "valid": [], "invalid": []}
    keys = []
    for kidx in range(2):
        seed = seed_for(f"mayors key {kidx}")
        rvk, rsk = M.KeyGen(var, ShakeDrbg(seed))
        keys.append((rvk, rsk))
        out["keys"].append({"seed": seed.hex(), "pk": M.EncodePublicKey(rvk).hex()})
    msgs = [b"", b"abc", b"MayoRS test vector", bytes(range(200))]
    for idx, msg in enumerate(msgs):
        signer = idx % 2
        order = (0, 1) if idx < 2 else (1, 0)
        seed = seed_for(f"mayors {idx}")
        ring = (keys[order[0]][0], keys[order[1]][0])
        sig = M.Sign(keys[signer][1], msg, ring, var, ShakeDrbg(seed))
        out["valid"].append({"signer": signer, "ring_order": list(order), "msg": msg.hex(),
                             "seed": seed.hex(), "sig": M.EncodeSignature(*sig).hex()})
    base = bytes.fromhex(out["valid"][1]["sig"])
    msg1 = bytes.fromhex(out["valid"][1]["msg"])
    neg = [
        ("altered message", msg1 + b"!", base),
        ("length 676", msg1, base[:-1]),
        ("flipped u_0 nibble", msg1, bytes([base[0] ^ 1]) + base[1:]),
        ("flipped seed bit", msg1, base[:-1] + bytes([base[-1] ^ 1])),
    ]
    for why, msg, sig in neg:
        out["invalid"].append({"reason": why, "ring_order": [0, 1], "msg": msg.hex(), "sig": sig.hex()})
    return out


def mayo_check(v):
    var = M.RESOLVED
    p = M.params(var)
    ok = True
    keys = []
    for kk in v["keys"]:
        rvk, rsk = M.KeyGen(var, ShakeDrbg(bytes.fromhex(kk["seed"])))
        ok &= M.EncodePublicKey(rvk).hex() == kk["pk"]
        ok &= M.DecodePublicKey(p, bytes.fromhex(kk["pk"])) == rvk
        keys.append((rvk, rsk))
    for e in v["valid"]:
        ring = (keys[e["ring_order"][0]][0], keys[e["ring_order"][1]][0])
        msg = bytes.fromhex(e["msg"])
        sig = M.Sign(keys[e["signer"]][1], msg, ring, var, ShakeDrbg(bytes.fromhex(e["seed"])))
        ok &= M.EncodeSignature(*sig).hex() == e["sig"]
        ok &= M.VerifyEncoded(ring, msg, bytes.fromhex(e["sig"]), var) == M.VALID
        ok &= M.VerifyEncoded((ring[1], ring[0]), msg, bytes.fromhex(e["sig"]), var) == M.VALID
    for e in v["invalid"]:
        ring = (keys[e["ring_order"][0]][0], keys[e["ring_order"][1]][0])
        ok &= M.VerifyEncoded(ring, bytes.fromhex(e["msg"]), bytes.fromhex(e["sig"]), var) == M.INVALID
    return ok


if __name__ == "__main__":
    mode = sys.argv[1] if len(sys.argv) > 1 else "check"
    if mode == "generate":
        os.makedirs(OUT, exist_ok=True)
        for name, gen in (("falconrs.json", falcon_generate), ("mayors.json", mayo_generate)):
            with open(os.path.join(OUT, name), "w") as fh:
                json.dump(gen(), fh, indent=1)
            print("wrote", name)
    for name, chk in (("falconrs.json", falcon_check), ("mayors.json", mayo_check)):
        with open(os.path.join(OUT, name)) as fh:
            v = json.load(fh)
        print(f"{name}: replay {'OK' if chk(v) else 'FAILED'} "
              f"({len(v['valid'])} valid, {len(v['invalid'])} invalid)")
