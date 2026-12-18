"""MAYO round 2 (sources/text/MAYO_round2_spec.txt), written from the specification text.

Line numbers in comments refer to MAYO_round2_spec.txt. Checked against the official round 2
KATs (vendor/MAYO-C, tag round2) by impl/test_mayo_kat.py.

Field elements of F16 = Z2[x]/(x^4+x+1) are ints 0..15 with bit i = coefficient of x^i
(EncodeF16, 428-431). Vectors are numpy uint8 arrays.

One deviation knob, `packing`, exists only for odd m (MayoRS, I-D Appendix A):
  "per_vector": Algorithm 3 EncodeMatrices as written -- each m-vector Encode_vec'd separately,
                padded to ceil(m/2) bytes (MAYO 441-444, 483-495).
  "contiguous": all nibbles of the sequence packed back to back; this matches the byte counts
                P1/P2/P3 bytes = m * (#entries) / 2 (MAYO 235-241) and the I-D's 1569-byte key.
For even m the two are identical.
"""
import hashlib

import numpy as np
from Crypto.Cipher import AES

# --- F16 arithmetic (MAYO 280-281) ---
def _gf16_mul(a, b):
    r = 0
    for i in range(4):
        if (b >> i) & 1:
            r ^= a << i
    for d in (6, 5, 4):  # reduce by x^4 + x + 1
        if (r >> d) & 1:
            r ^= 0b10011 << (d - 4)
    return r


MUL = np.array([[_gf16_mul(a, b) for b in range(16)] for a in range(16)], dtype=np.uint8)
INV = np.zeros(16, dtype=np.uint8)
for _a in range(1, 16):
    for _b in range(1, 16):
        if MUL[_a, _b] == 1:
            INV[_a] = _b


def xor_reduce(a, axis):
    return np.bitwise_xor.reduce(a, axis=axis)


def matvec(A, x):
    """A (r x c) times x (c) over F16."""
    return xor_reduce(MUL[A, x[None, :]], axis=1)


# --- Parameter sets (f(z): MAYO 824-827; Table 2.1: MAYO 842-857) ---
class Params:
    def __init__(self, name, n, m, o, k, salt_bytes, digest_bytes, pk_seed_bytes, f_tail,
                 packing="per_vector", sk_seed_bytes=None):
        self.name, self.n, self.m, self.o, self.k = name, n, m, o, k
        self.q = 16
        self.salt_bytes, self.digest_bytes, self.pk_seed_bytes = salt_bytes, digest_bytes, pk_seed_bytes
        # sk seed bytes = R bytes = salt bytes (MAYO 227-228)
        self.sk_seed_bytes = salt_bytes if sk_seed_bytes is None else sk_seed_bytes
        self.f_tail = f_tail  # {degree: coefficient} of f(z) - z^m
        self.packing = packing
        v = n - o
        self.v = v
        self.O_bytes = (v * o + 1) // 2  # MAYO 229
        self.v_bytes = (v + 1) // 2  # MAYO 233
        self.n_P1 = v * (v + 1) // 2  # number of upper-triangular entries
        self.n_P2 = v * o
        self.n_P3 = o * (o + 1) // 2
        self.P1_bytes = self._seq_bytes(self.n_P1)
        self.P2_bytes = self._seq_bytes(self.n_P2)
        self.P3_bytes = self._seq_bytes(self.n_P3)
        self.cpk_bytes = pk_seed_bytes + self.P3_bytes
        self.sig_bytes = (n * k + 1) // 2 + salt_bytes  # MAYO 257
        self.m_bytes = (m + 1) // 2  # ceil(m log q / 8)
        self.r_bytes = (k * o + 1) // 2

    def _seq_bytes(self, entries):
        if self.packing == "per_vector":
            return entries * ((self.m + 1) // 2)
        return (entries * self.m + 1) // 2


F_TAIL = {  # MAYO 824-827; x = 2, x^2 = 4, x^3 = 8, x^2+x+1 = 7
    64: {3: 8, 2: 2, 0: 8},
    78: {2: 1, 1: 1, 0: 8},
    108: {3: 7, 2: 1, 0: 8},
    142: {3: 1, 2: 8, 0: 4},
}

MAYO1 = Params("MAYO1", 86, 78, 8, 10, 24, 32, 16, F_TAIL[78])
MAYO2 = Params("MAYO2", 81, 64, 17, 4, 24, 32, 16, F_TAIL[64])


# --- Encodings (MAYO 423-510) ---
def encode_vec(x):
    """Encode_vec: element 2i in the low nibble, 2i+1 in the high nibble; zero nibble pad."""
    x = np.asarray(x, dtype=np.uint8)
    if len(x) % 2:
        x = np.concatenate([x, np.zeros(1, dtype=np.uint8)])
    return (x[0::2] | (x[1::2] << 4)).astype(np.uint8).tobytes()


def decode_vec(length, b):
    a = np.frombuffer(bytes(b), dtype=np.uint8)
    out = np.empty(2 * len(a), dtype=np.uint8)
    out[0::2] = a & 15
    out[1::2] = a >> 4
    return out[:length].copy()


def _entry_indices(r, c, triangular):
    """(i, j) in Algorithm 3 order: row-major, skipping j < i if triangular (MAYO 487-495)."""
    return [(i, j) for i in range(r) for j in range(c) if (i <= j or not triangular)]


def encode_matrices(p, r, c, A, triangular):
    """Algorithm 3 EncodeMatrices; A has shape (m, r, c)."""
    idx = _entry_indices(r, c, triangular)
    if p.packing == "per_vector":
        return b"".join(encode_vec(A[:, i, j]) for (i, j) in idx)
    return encode_vec(np.concatenate([A[:, i, j] for (i, j) in idx]))


def decode_matrices(p, r, c, b, triangular):
    idx = _entry_indices(r, c, triangular)
    A = np.zeros((p.m, r, c), dtype=np.uint8)
    if p.packing == "per_vector":
        step = (p.m + 1) // 2
        for t, (i, j) in enumerate(idx):
            A[:, i, j] = decode_vec(p.m, b[t * step:(t + 1) * step])
    else:
        flat = decode_vec(len(idx) * p.m, b).reshape(len(idx), p.m)
        rows = np.array([i for i, _ in idx])
        cols = np.array([j for _, j in idx])
        A[:, rows, cols] = flat.T
    return A


def decode_O(p, b):
    return decode_vec(p.v * p.o, b).reshape(p.v, p.o)


def shake256(data, length):
    return hashlib.shake_256(data).digest(length)


def aes128ctr(seed, length):
    """AES-128-CTR(seed, l): encryptions of the 16-byte counter blocks 0, 1, ... (MAYO 413-420)."""
    nblocks = (length + 15) // 16
    blocks = b"".join(i.to_bytes(16, "big") for i in range(nblocks))
    return AES.new(seed, AES.MODE_ECB).encrypt(blocks)[:length]


def upper(M):
    """Upper(M) (MAYO 318-322); M has shape (..., r, r)."""
    U = np.triu(M ^ np.swapaxes(M, -1, -2), 1)
    d = np.arange(M.shape[-1])
    U[..., d, d] = M[..., d, d]
    return U


# --- E^l: multiplication by z^l in F16[z]/(f(z)) (MAYO 260, 168-172) ---
def mul_z(p, y):
    """E y for y = sum y[i] z^i; f(z) = z^m + tail, so z^m = tail (characteristic 2)."""
    if p.f_tail is None:
        raise ValueError(f"f(z) of degree m = {p.m} is not defined")
    top = y[-1]
    out = np.concatenate([np.zeros(1, dtype=np.uint8), y[:-1]])
    if top:
        for d, coef in p.f_tail.items():
            out[d] ^= MUL[top, coef]
    return out


def mul_E_pow(p, l, y):
    for _ in range(l):
        y = mul_z(p, y)
    return y


# --- Linear algebra (Algorithms 1, 2; MAYO 351-397) ---
def EF(B):
    B = B.copy()
    rows, cols = B.shape
    pivot_row = pivot_col = 0
    while pivot_row < rows and pivot_col < cols:
        possible = [i for i in range(pivot_row, rows) if B[i, pivot_col] != 0]
        if not possible:
            pivot_col += 1
            continue
        nxt = min(possible)
        B[[pivot_row, nxt]] = B[[nxt, pivot_row]]
        B[pivot_row] = MUL[INV[B[pivot_row, pivot_col]], B[pivot_row]]
        for row in range(nxt + 1, rows):
            B[row] ^= MUL[B[row, pivot_col], B[pivot_row]]
        pivot_row += 1
        pivot_col += 1
    return B


def sample_solution(A, y, r):
    m, ko = A.shape
    x = r.copy()
    y = y ^ matvec(A, r)
    Ay = EF(np.concatenate([A, y[:, None]], axis=1))
    A, y = Ay[:, :ko], Ay[:, ko].copy()
    if not A[m - 1].any():
        return None
    for row in range(m - 1, -1, -1):
        nz = np.nonzero(A[row])[0]
        c = nz[0]
        x[c] ^= y[row]
        y ^= MUL[y[row], A[:, c]]
    return x


# --- Key generation (Algorithms 4-6) ---
def expand_P12(p, seed_pk):
    P = aes128ctr(seed_pk, p.P1_bytes + p.P2_bytes)
    P1 = decode_matrices(p, p.v, p.v, P[:p.P1_bytes], True)
    P2 = decode_matrices(p, p.v, p.o, P[p.P1_bytes:p.P1_bytes + p.P2_bytes], False)
    return P1, P2


def _mat_mul_seq(A, B):
    """A (m, r, s) times B (m, s, t), or a shared 2-D operand, over F16."""
    if A.ndim == 2:
        A = np.broadcast_to(A, (B.shape[0],) + A.shape)
    if B.ndim == 2:
        B = np.broadcast_to(B, (A.shape[0],) + B.shape)
    return xor_reduce(MUL[A[:, :, :, None], B[:, None, :, :]], axis=2)


def compact_keygen(p, seed_sk):
    S = shake256(seed_sk, p.pk_seed_bytes + p.O_bytes)
    seed_pk = S[:p.pk_seed_bytes]
    O = decode_O(p, S[p.pk_seed_bytes:p.pk_seed_bytes + p.O_bytes])
    P1, P2 = expand_P12(p, seed_pk)
    OT = O.T.copy()
    P3 = upper(_mat_mul_seq(_mat_mul_seq(OT, P1), O) ^ _mat_mul_seq(OT, P2))  # minus = plus
    cpk = seed_pk + encode_matrices(p, p.o, p.o, P3, True)
    return cpk, seed_sk


def expand_sk(p, csk):
    seed_sk = csk[:p.sk_seed_bytes]
    S = shake256(seed_sk, p.pk_seed_bytes + p.O_bytes)
    seed_pk = S[:p.pk_seed_bytes]
    O = decode_O(p, S[p.pk_seed_bytes:p.pk_seed_bytes + p.O_bytes])
    P1, P2 = expand_P12(p, seed_pk)
    L = _mat_mul_seq(P1 ^ np.swapaxes(P1, 1, 2), O) ^ P2
    return {"seed_sk": seed_sk, "O": O, "P1": P1, "L": L}


def expand_pk(p, cpk):
    seed_pk = cpk[:p.pk_seed_bytes]
    P1, P2 = expand_P12(p, seed_pk)
    P3 = decode_matrices(p, p.o, p.o, cpk[p.pk_seed_bytes:p.pk_seed_bytes + p.P3_bytes], True)
    return {"P1": P1, "P2": P2, "P3": P3}


def full_P(p, epk):
    """P_a = [[P1_a, P2_a], [0, P3_a]] for all a, shape (m, n, n)."""
    P = np.zeros((p.m, p.n, p.n), dtype=np.uint8)
    P[:, :p.v, :p.v] = epk["P1"]
    P[:, :p.v, p.v:] = epk["P2"]
    P[:, p.v:, p.v:] = epk["P3"]
    return P


# --- P*(s) (Algorithm 8 lines 19-26) ---
def P_star(p, P, s):
    """P has shape (m, n, n) (full_P); s is a vector of k*n elements."""
    k, n = p.k, p.n
    si = [s[i * n:(i + 1) * n] for i in range(k)]
    sP = [xor_reduce(MUL[si[i][None, :, None], P], axis=1) for i in range(k)]  # (m, n): s_i^T P_a
    y = np.zeros(p.m, dtype=np.uint8)
    l = 0
    for i in range(k):
        for j in range(k - 1, i - 1, -1):
            if i == j:
                u = xor_reduce(MUL[sP[i], si[i][None, :]], axis=1)
            else:
                u = xor_reduce(MUL[sP[i], si[j][None, :]], axis=1) ^ xor_reduce(MUL[sP[j], si[i][None, :]], axis=1)
            y ^= mul_E_pow(p, l, u)
            l += 1
    return y


# --- Preimage sampling core (Algorithm 7 lines 21-45) ---
def presample_attempt(p, esk, t, vs, r):
    """One iteration of Algorithm 7's loop body for target t with vinegar vs and randomness r.
    Returns s (k*n vector) or None if SampleSolution returns bottom."""
    k, o, m = p.k, p.o, p.m
    P1, L, O = esk["P1"], esk["L"], esk["O"]
    A = np.zeros((m, k * o), dtype=np.uint8)
    y = t.copy()
    Ms = [xor_reduce(MUL[vs[i][None, :, None], L], axis=1) for i in range(k)]  # (m, o): row j = v_i^T L_j
    vP = [xor_reduce(MUL[vs[i][None, :, None], P1], axis=1) for i in range(k)]  # (m, v)
    l = 0
    for i in range(k):
        for j in range(k - 1, i - 1, -1):
            if i == j:
                u = xor_reduce(MUL[vP[i], vs[i][None, :]], axis=1)
            else:
                u = xor_reduce(MUL[vP[i], vs[j][None, :]], axis=1) ^ xor_reduce(MUL[vP[j], vs[i][None, :]], axis=1)
            y ^= mul_E_pow(p, l, u)
            EMj = np.stack([mul_E_pow(p, l, Ms[j][:, c]) for c in range(o)], axis=1)
            A[:, i * o:(i + 1) * o] ^= EMj
            if i != j:
                EMi = np.stack([mul_E_pow(p, l, Ms[i][:, c]) for c in range(o)], axis=1)
                A[:, j * o:(j + 1) * o] ^= EMi
            l += 1
    x = sample_solution(A, y, r)
    if x is None:
        return None
    s = np.zeros(k * p.n, dtype=np.uint8)
    for i in range(k):
        xi = x[i * o:(i + 1) * o]
        s[i * p.n:(i + 1) * p.n] = np.concatenate([vs[i] ^ matvec(O, xi), xi])
    return s


# --- Algorithms 7 and 8 ---
def sign(p, esk, M, R):
    """MAYO.Sign with the optional randomizer R given explicitly (Algorithm 7 line 9)."""
    Md = shake256(M, p.digest_bytes)
    salt = shake256(Md + R + esk["seed_sk"], p.salt_bytes)
    t = decode_vec(p.m, shake256(Md + salt, p.m_bytes))
    s = None
    for ctr in range(256):
        V = shake256(Md + salt + esk["seed_sk"] + bytes([ctr]), p.k * p.v_bytes + p.r_bytes)
        vs = [decode_vec(p.v, V[i * p.v_bytes:(i + 1) * p.v_bytes]) for i in range(p.k)]
        r = decode_vec(p.k * p.o, V[p.k * p.v_bytes:p.k * p.v_bytes + p.r_bytes])
        s = presample_attempt(p, esk, t, vs, r)
        if s is not None:
            break
    if s is None:  # the specification does not say what happens after 256 failures
        raise RuntimeError("no solution after 256 attempts")
    return encode_vec(s) + salt


def verify(p, epk, M, sig):
    nk2 = (p.n * p.k + 1) // 2
    salt = sig[nk2:nk2 + p.salt_bytes]
    s = decode_vec(p.k * p.n, sig)
    Md = shake256(M, p.digest_bytes)
    t = decode_vec(p.m, shake256(Md + salt, p.m_bytes))
    y = P_star(p, full_P(p, epk), s)
    return 0 if np.array_equal(y, t) else -1
