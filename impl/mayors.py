"""MayoRS (draft-hashimoto-cfrg-deniable-sigs-00, Appendix A), written from the I-D text.

Comments give I-D line numbers (sources/draft-hashimoto-cfrg-deniable-sigs-00.txt) and MAYO round 2
line numbers (sources/text/MAYO_round2_spec.txt). MAYO's building blocks come from impl/mayo.py,
which matches the official round 2 KATs (impl/test_mayo_kat.py).

The I-D leaves several things undefined or contradictory. They are collected in `Variant`.
`AS_WRITTEN` holds what the I-D says (None where it says nothing); running with it stops at the
places recorded in tasks/todo.md ("止まった箇所の記録", S1-S5). `RESOLVED` holds the choices made
AFTER those stops, each marked with its stop id. RESOLVED is ours, not the authors': it makes the
scheme run end to end, but it is not interoperable with any other implementation.
"""
import os

import numpy as np

import mayo
from mayo import decode_vec, encode_vec, shake256

FAIL = "FAIL"
VALID = "VALID"
INVALID = "INVALID"

# --- A.1 Parameters (I-D 1359-1416) ---
lam = 128
salt_len = 24
seed_len = 32  # = 2 * lambda / 8 (I-D 1390-1391)
q = 16
m = 69
n = 69
k = 9
o = 9


class Variant:
    def __init__(self, name, pk_seed_bytes, sk_seed_bytes, f_tail, packing, hash_dispatch):
        self.name = name
        self.pk_seed_bytes = pk_seed_bytes  # S1: not in Table 2
        self.sk_seed_bytes = sk_seed_bytes  # S1: not in Table 2
        self.f_tail = f_tail  # S2: no degree-69 f(z) anywhere
        self.packing = packing  # S3: "compact public key encoding of [MAYO]" vs 1569 octets
        self.hash_dispatch = hash_dispatch  # S4: Hash/HashSeed definitions vs uses


AS_WRITTEN = Variant(
    "as-written",
    pk_seed_bytes=None,
    sk_seed_bytes=None,
    f_tail=None,
    packing="per_vector",  # MAYO Algorithm 3 as written (MAYO 483-495)
    hash_dispatch="as_defined",  # I-D 1487-1491 as written
)

RESOLVED = Variant(
    "resolved",
    pk_seed_bytes=16,  # S1: the value that makes cpk = 1569 octets (I-D 1416); MAYO's for all sets
    sk_seed_bytes=24,  # S1: MAYO's level-1 value (MAYO Table 2.2 caption, 862-865); internal only
    f_tail={0: 1, 1: 2, 2: 13},  # S2: first hit of checks/find_f69.py (irreducible, det Z(9x9) != 0)
    packing="contiguous",  # S3: gives 16 + ceil(69*45/2) = 1569 (I-D 1416)
    hash_dispatch="by_tuple_form",  # S4: I-D 1493-1496 and A.8 (I-D 1721-1782)
)


def params(var):
    """MAYO parameter object for (n, m, o, k) = (69, 69, 9, 9) under variant `var`."""
    if var.pk_seed_bytes is None or var.sk_seed_bytes is None:
        raise NotImplementedError("S1: pk_seed_bytes / sk_seed_bytes are not specified (I-D Table 2, 1363-1383)")
    if getattr(var, "_params", None) is not None:  # one Params object per variant
        return var._params
    # salt_bytes / digest_bytes of MAYO are not used by MayoRS (MayoPreSmp takes the target directly)
    var._params = mayo.Params("MayoRS-" + var.name, n, m, o, k, salt_bytes=var.sk_seed_bytes, digest_bytes=0,
                       pk_seed_bytes=var.pk_seed_bytes, f_tail=var.f_tail, packing=var.packing,
                       sk_seed_bytes=var.sk_seed_bytes)
    return var._params


# --- Keys: rvk = P (I-D 1536-1545). P carries seed_pk so that the compact encoding exists (S5). ---
class PublicKey:
    def __init__(self, p, seed_pk, P3):
        self.p = p
        self.seed_pk = seed_pk
        self.P3 = P3
        self._P = None

    def full(self):
        if self._P is None:
            P1, P2 = mayo.expand_P12(self.p, self.seed_pk)
            self._P = mayo.full_P(self.p, {"P1": P1, "P2": P2, "P3": self.P3})
        return self._P

    def __eq__(self, other):
        return isinstance(other, PublicKey) and EncodePublicKey(self) == EncodePublicKey(other)


def EncodePublicKey(P):
    """'the compact public key encoding of [MAYO]' (I-D 1434-1435): seed_pk || EncodeP(3) (MAYO 563)."""
    return P.seed_pk + mayo.encode_matrices(P.p, o, o, P.P3, True)


def DecodePublicKey(p, b):
    """Not in the I-D. Inverse of EncodePublicKey with the checks of a 'well-formed' key."""
    if len(b) != p.cpk_bytes:
        return FAIL
    body = b[p.pk_seed_bytes:]
    if p.packing == "contiguous" and (p.n_P3 * m) % 2 and body[-1] >> 4:
        return FAIL  # the pad nibble must be zero
    P3 = mayo.decode_matrices(p, o, o, body, True)
    P = PublicKey(p, b[:p.pk_seed_bytes], P3)
    return P if EncodePublicKey(P) == b else FAIL


def _well_formed(P, p):
    return (isinstance(P, PublicKey) and P.p is p and isinstance(P.seed_pk, bytes)
            and len(P.seed_pk) == p.pk_seed_bytes and P.P3.shape == (m, o, o)
            and int(P.P3.max(initial=0)) < 16 and not np.tril(P.P3, -1).any())


# --- A.3 Helper functions (I-D 1498-1529) ---
def RandomVectorFq(length, randombytes):
    return decode_vec(length, randombytes((length + 1) // 2))


def MayoTpdGen(p, randombytes):
    """MAYO.CompactKeyGen + ExpandSK/ExpandPK (MAYO 531-616) with a fresh random seed_sk."""
    seed_sk = randombytes(p.sk_seed_bytes)
    cpk, csk = mayo.compact_keygen(p, seed_sk)
    P = DecodePublicKey(p, cpk)
    tp = mayo.expand_sk(p, csk)
    return P, tp


def MayoPreSmp(p, tp, c, randombytes):
    """MAYO.Sign lines 13-45 (MAYO 640-678) with t := c and fresh random v_i, r (I-D 1521-1529).
    256 attempts = ctr 0..255 of MAYO.Sign line 14."""
    for _ in range(256):
        vs = [RandomVectorFq(p.v, randombytes) for _ in range(k)]
        r = RandomVectorFq(k * o, randombytes)
        u = mayo.presample_attempt(p, tp, c, vs, r)
        if u is not None:
            return u
    return FAIL


def P_star(P, u):
    """P* (MAYO.Verify lines 19-26, MAYO 709-740)."""
    return mayo.P_star(P.p, P.full(), u)


# --- A.2 Hashing (I-D 1418-1496) ---
def EncodeVec(x):
    return encode_vec(x)


def DecodeVec(length, b):
    return decode_vec(length, b)


def EncodeRingContext(idx, ring, msg, x):
    P_0, P_1 = ring
    return bytes([idx]) + EncodePublicKey(P_0) + EncodePublicKey(P_1) + EncodeVec(x) + msg


def EncodeSeedContext(zero, seed, salt):
    return bytes([0x00]) + seed + salt


def _encode(tup, var, which):
    if var.hash_dispatch == "as_defined":
        # I-D 1487-1491: Hash uses EncodeRingContext, HashSeed uses EncodeSeedContext.
        return EncodeRingContext(*tup) if which == "Hash" else EncodeSeedContext(*tup)
    # by_tuple_form (S4): the encoding follows the tuple's form (I-D 1493-1496).
    return EncodeSeedContext(*tup) if len(tup) == 3 else EncodeRingContext(*tup)


def Hash(tup, var):
    return DecodeVec(m, shake256(_encode(tup, var, "Hash"), (m + 1) // 2))


def HashSeed(tup, var):
    return shake256(_encode(tup, var, "HashSeed"), seed_len)


# --- A.4 KeyGen (I-D 1536-1545) ---
def KeyGen(var=RESOLVED, randombytes=os.urandom):
    p = params(var)
    P, tp = MayoTpdGen(p, randombytes)
    rvk = P
    rsk = (P, tp)
    return rvk, rsk


# --- A.5 CanonicalRing (I-D 1573-1590) ---
def CanonicalRing(rvks):
    if not isinstance(rvks, (tuple, list)) or len(rvks) != 2:
        return FAIL
    rvk_0, rvk_1 = rvks
    if not isinstance(rvk_0, PublicKey):
        return FAIL
    p = rvk_0.p
    for rvk in (rvk_0, rvk_1):
        if not _well_formed(rvk, p):
            return FAIL
    e0 = EncodePublicKey(rvk_0)
    e1 = EncodePublicKey(rvk_1)
    if e0 == e1:
        return FAIL
    if e0 < e1:
        return (rvk_0, rvk_1)
    return (rvk_1, rvk_0)


# --- A.6 Sign (I-D 1603-1640) ---
def Sign(rsk, msg, rvks, var=RESOLVED, randombytes=os.urandom):
    P_signer, tp = rsk
    p = P_signer.p
    RL = CanonicalRing(rvks)
    if RL == FAIL:
        return FAIL
    P_0, P_1 = RL
    if P_signer == P_0:
        i = 0
    elif P_signer == P_1:
        i = 1
    else:
        return FAIL
    j = 1 - i
    salt = randombytes(salt_len)
    # t is a random m-dimensional vector over F_q
    t = RandomVectorFq(m, randombytes)
    ctx = (j, RL, msg, t)
    if j == 0:
        seed = HashSeed((0, RL, msg, t), var)
        ctx = (0, seed, salt)
    c_j = Hash(ctx, var)
    # u_j is a random k*n-dimensional vector over F_q
    u_j = RandomVectorFq(k * n, randombytes)
    ctx = (i, RL, msg, c_j ^ P_star(RL[j], u_j))
    if i == 0:
        seed = HashSeed(ctx, var)
        ctx = (0, seed, salt)
    c_i = Hash(ctx, var)
    u_i = MayoPreSmp(p, tp, t ^ c_i, randombytes)  # t - c_i over F_16
    if isinstance(u_i, str) and u_i == FAIL:
        return FAIL
    u = [None, None]
    u[i], u[j] = u_i, u_j
    sig = (salt, seed, u[0], u[1])
    return sig


# --- A.7 Verify (I-D 1685-1719) ---
def _is_vec(u):
    return isinstance(u, np.ndarray) and u.dtype == np.uint8 and u.shape == (k * n,) and int(u.max(initial=0)) < 16


def Verify(rvks, msg, sig, var=RESOLVED):
    RL = CanonicalRing(rvks)
    if RL == FAIL:
        return INVALID
    P_0, P_1 = RL
    if not (isinstance(sig, tuple) and len(sig) == 4):
        return INVALID
    salt, seed, u_0, u_1 = sig
    if not (isinstance(salt, bytes) and len(salt) == salt_len):
        return INVALID
    if not (isinstance(seed, bytes) and len(seed) == seed_len):
        return INVALID
    for u in (u_0, u_1):
        if not _is_vec(u):
            return INVALID
    c_0 = Hash((0, seed, salt), var)
    c_1 = Hash((1, RL, msg, c_0 ^ P_star(P_0, u_0)), var)
    if seed == HashSeed((0, RL, msg, c_1 ^ P_star(P_1, u_1)), var):
        return VALID
    return INVALID


# --- A.9 Signature encoding (I-D 1784-1830) ---
def EncodeSignature(salt, seed, u_0, u_1):
    x = np.concatenate([u_0, u_1]).astype(np.int64)
    b = bytes(int(x[2 * idx] + 16 * x[2 * idx + 1]) for idx in range(k * n))
    return b + salt + seed


def DecodeSignature(enc):
    if len(enc) != k * n + salt_len + seed_len:
        return FAIL
    x = np.zeros(2 * k * n, dtype=np.uint8)
    for idx in range(k * n):
        x[2 * idx] = enc[idx] % 16
        x[2 * idx + 1] = enc[idx] // 16
    u_0 = x[:k * n].copy()
    u_1 = x[k * n:].copy()
    salt = bytes(enc[k * n:k * n + salt_len])
    seed = bytes(enc[k * n + salt_len:])
    return (salt, seed, u_0, u_1)


def VerifyEncoded(rvks, msg, enc, var=RESOLVED):
    sig = DecodeSignature(enc)
    if sig == FAIL:
        return INVALID
    return Verify(rvks, msg, sig, var)
