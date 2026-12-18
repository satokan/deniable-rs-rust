"""FalconRS (draft-hashimoto-cfrg-deniable-sigs-00, Section 5) -- verification side.

Each function follows the I-D pseudocode literally. Comments give the I-D line numbers
(sources/draft-hashimoto-cfrg-deniable-sigs-00.txt) or the Falcon v1.2 line numbers
(sources/text/Falcon_spec_v1.2.txt) of the text being implemented.

Keys are handled as polynomials (lists of n ints), as the I-D's algorithms do (I-D 397-398).
The I-D defines no procedure for decoding a public key from octets (feedback A5).
"""
import hashlib

FAIL = "FAIL"
VALID = "VALID"
INVALID = "INVALID"

# --- 5.1 Parameters (I-D 402-438) ---
n = 512
q = 12289
salt_len = 40
eta_prime = 1633
beta_sig_sq = 51052090
sig_len = 1288
LOGN = 9


def _is_poly(a):
    """'contains exactly n integer coefficients' (I-D 592, 932)."""
    return isinstance(a, (list, tuple)) and len(a) == n and all(type(x) is int for x in a)


# --- 5.2 Notation (I-D 463-520) ---
def center_mod_q(a):
    """CenterModQ: coefficient-wise reduction into [-6144, 6144] (I-D 486)."""
    out = []
    for x in a:
        r = x % q
        out.append(r - q if r > q // 2 else r)
    return out


def norm_sq(*polys):
    """NormSq(a_0, ..., a_t) (I-D 488-490)."""
    return sum(x * x for p in polys for x in p)


def poly_mul_modq(a, b):
    """a * b in R_q = Z_q[x]/(x^n + 1), result in [0, q-1] (I-D 479-484)."""
    r = [0] * n
    for i, ai in enumerate(a):
        if ai == 0:
            continue
        for j, bj in enumerate(b):
            k = i + j
            if k < n:
                r[k] += ai * bj
            else:
                r[k - n] -= ai * bj
    return [x % q for x in r]


# --- 5.3.2 HashToPoint = Falcon Algorithm 3 (Falcon 1276-1293) ---
def hash_to_point(data):
    k = (1 << 16) // q
    out_len = 4 * n
    while True:
        stream = hashlib.shake_256(data).digest(out_len)  # SHAKE256 output is prefix-consistent
        c, pos = [], 0
        while len(c) < n and pos + 2 <= len(stream):
            t = (stream[pos] << 8) | stream[pos + 1]  # big-endian 16-bit chunk (Falcon 1277-1279)
            pos += 2
            if t < k * q:
                c.append(t % q)
        if len(c) == n:
            return c
        out_len *= 2


# --- 5.3.4 EncodePublicKey = Falcon 3.11.4 (Falcon 2105-2118; bit order 3.11.1, 1971-1988) ---
def encode_public_key(h):
    acc, nbits = 0, 0
    for x in h:
        acc = (acc << 14) | x
        nbits += 14
    pad = (-nbits) % 8
    body = (acc << pad).to_bytes((nbits + pad) // 8, "big")
    return bytes([0x00 | LOGN]) + body  # header 0000nnnn


# --- 5.4.1 CanonicalRing (I-D 580-607) ---
def canonical_ring(keys):
    if not isinstance(keys, (list, tuple)) or len(keys) != 2:
        return FAIL
    for h in keys:
        if not _is_poly(h):
            return FAIL
        if any(x < 0 or x > q - 1 for x in h):
            return FAIL
    e0 = encode_public_key(keys[0])
    e1 = encode_public_key(keys[1])
    if e0 == e1:
        return FAIL
    if e0 < e1:  # Python bytes comparison is lexicographic over unsigned octets (I-D 609-610)
        return (keys[0], keys[1])
    return (keys[1], keys[0])


# --- 5.4.2 HashRingMessage (I-D 629-644) ---
def hash_ring_message(salt, RL, msg):
    h_0, h_1 = RL
    data = salt + encode_public_key(h_0) + encode_public_key(h_1) + msg
    return hash_to_point(data)


# --- 5.9 FalconRS.Verify (I-D 910-946) ---
def verify(rvks, msg, sig):
    RL = canonical_ring(rvks)
    if RL == FAIL:
        return INVALID
    if not (isinstance(sig, tuple) and len(sig) == 3):
        return INVALID
    salt, u_0, u_1 = sig
    if not (isinstance(salt, bytes) and len(salt) == salt_len):
        return INVALID
    for u in (u_0, u_1):
        if not _is_poly(u):
            return INVALID
    if norm_sq(u_0, u_1) > beta_sig_sq:
        return INVALID
    h_0, h_1 = RL
    c = hash_ring_message(salt, RL, msg)
    t0 = poly_mul_modq(h_0, u_0)
    t1 = poly_mul_modq(h_1, u_1)
    v = center_mod_q([c[k] - t0[k] - t1[k] for k in range(n)])
    if norm_sq(u_0, u_1, v) <= beta_sig_sq:
        return VALID
    return INVALID


# --- 5.11.2 Signature Encoding (I-D 1013-1169) ---
def compress_poly(u):
    """CompressPoly (I-D 1021-1050)."""
    bits = []
    for k in range(n):
        a = abs(u[k])
        if a > 2047:
            return FAIL
        bits.append(1 if u[k] < 0 else 0)
        bits.extend((a >> s) & 1 for s in range(6, -1, -1))  # 7 LSBs of a, MSB first
        bits.extend([0] * (a // 128))
        bits.append(1)
    bits.extend([0] * ((-len(bits)) % 8))
    out = bytearray()
    for i in range(0, len(bits), 8):
        byte = 0
        for b in bits[i:i + 8]:
            byte = (byte << 1) | b
        out.append(byte)
    return bytes(out)


class _Past(Exception):
    pass


def decompress_poly(b):
    """DecompressPoly (I-D 1069-1107)."""
    pos = 0
    total = 8 * len(b)

    def next_bit():
        nonlocal pos
        if pos >= total:  # 'reads past the end of b' (I-D 1078)
            raise _Past
        bit = (b[pos >> 3] >> (7 - (pos & 7))) & 1
        pos += 1
        return bit

    u = [0] * n
    try:
        for k in range(n):
            sign = next_bit()
            low = 0
            for _ in range(7):
                low = (low << 1) | next_bit()
            high = 0
            while next_bit() == 0:
                high += 1
                if high > 15:
                    return FAIL
            a = 128 * high + low
            if a == 0 and sign == 1:
                return FAIL
            u[k] = -a if sign == 1 else a
    except _Past:
        return FAIL
    length = (pos + 7) // 8
    for p in range(pos, 8 * length):  # unread bits of the last read octet (I-D 1104-1105)
        if (b[p >> 3] >> (7 - (p & 7))) & 1:
            return FAIL
    return (u, length)


def encode_signature(salt, u_0, u_1):
    """EncodeSignature (I-D 1125-1142)."""
    b_0 = compress_poly(u_0)
    b_1 = compress_poly(u_1)
    if b_0 == FAIL or b_1 == FAIL:
        return FAIL
    enc = bytes([0x39]) + salt + b_0 + b_1
    if len(enc) > sig_len:
        return FAIL
    return enc + bytes(sig_len - len(enc))


def decode_signature(enc):
    """DecodeSignature (I-D 1144-1169)."""
    if len(enc) != sig_len:
        return FAIL
    if enc[0] != 0x39:
        return FAIL
    salt = enc[1:1 + salt_len]
    r0 = decompress_poly(enc[1 + salt_len:])
    if r0 == FAIL:
        return FAIL
    u_0, len_0 = r0
    r1 = decompress_poly(enc[1 + salt_len + len_0:])
    if r1 == FAIL:
        return FAIL
    u_1, len_1 = r1
    if any(x != 0 for x in enc[1 + salt_len + len_0 + len_1:]):
        return FAIL
    return (salt, u_0, u_1)


def verify_encoded(rvks, msg, enc):
    """A verifier that receives an encoded signature MUST reject it if DecodeSignature fails (I-D 1181-1183)."""
    sig = decode_signature(enc)
    if sig == FAIL:
        return INVALID
    return verify(rvks, msg, sig)
