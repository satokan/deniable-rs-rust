"""FalconRS (draft-hashimoto-cfrg-deniable-sigs-00, Section 5) -- key generation and signing side.

Each function follows the I-D pseudocode literally. Comments give the I-D line numbers
(sources/draft-hashimoto-cfrg-deniable-sigs-00.txt).

The procedures the I-D imports from Falcon (I-D 522-563) come from vendor/falcon.py
(tprest/falcon.py, commit 5145a818, MIT License; KATs checked by checks/run_vendor_kat.py):
  FalconKeygen  -> ntrugen.ntru_gen + Falcon.keygen (Falcon Algorithms 4-9)
  ffSampling    -> ffsampling.ffsampling_fft (Falcon Algorithm 11; SamplerZ = Algorithms 12-15)
  FFT / invFFT  -> fft.fft / fft.ifft (Falcon Section 3.5)
Everything else is written here from the I-D text.

Randomness: every random draw goes through one `randombytes(k)` callable (default os.urandom),
so that a deterministic source can be plugged in for test vectors (T5).
"""
import math
import os
import sys

_VENDOR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "vendor", "falcon.py")
if os.path.abspath(_VENDOR) not in sys.path:
    sys.path.insert(0, os.path.abspath(_VENDOR))

import falcon as _vf  # noqa: E402  (vendor)
from fft import fft, ifft  # noqa: E402  (vendor)
from ffsampling import ffsampling_fft  # noqa: E402  (vendor)
from ntt import div_zq  # noqa: E402  (vendor)

import falconrs as rs  # noqa: E402
from falconrs import FAIL, n, q, salt_len, eta_prime, beta_sig_sq  # noqa: E402

# --- 5.1 Parameters not used by the verification side (I-D 413-417) ---
sigma = 165.736617183
sigma_min = 1.277833697
sigma_max = 1.8205  # equals vendor samplerz.MAX_SIGMA


# --- 5.2 Notation (I-D 463-520) ---
def Round(x):
    """Round(a): each coefficient x is mapped to floor(x + 1/2) (I-D 497-498)."""
    return math.floor(x + 0.5)


def poly_mul_int(a, b):
    """Exact integer multiplication in R = Z[x]/(x^n + 1) (I-D 466, 479-481)."""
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
    return r


def UniformInteger(a, b, randombytes):
    """Uniform integer in [a, b] without modulo bias (I-D 509-514): rejection sampling."""
    size = b - a + 1
    nbits = (size - 1).bit_length()
    nbytes = (nbits + 7) // 8
    mask = (1 << nbits) - 1
    while True:
        r = int.from_bytes(randombytes(nbytes), "little") & mask
        if r < size:
            return a + r


def Bernoulli(p, randombytes):
    """Returns 1 with probability p (I-D 512).

    The I-D does not fix a finite-precision method (I-D 776-777). Here: compare a uniform
    64-bit integer with floor(p * 2^64), p being a double.
    """
    u = int.from_bytes(randombytes(8), "little")
    return 1 if u < int(p * (1 << 64)) else 0


# --- 5.3.1 FalconKeygen (I-D 528-538) ---
_PARAM = _vf.FalconParam(n=n, sigma=sigma, sigmin=sigma_min, sig_bound=beta_sig_sq, sig_bytelen=0)


def FalconKeygen():
    """Returns (sk, h), sk = (B_hat, T); T normalized with the I-D's sigma (I-D 533-536).

    Vendor Falcon.keygen uses only param.n and param.sigma; the other fields of _PARAM are unused.
    """
    f = _vf.Falcon(n)
    f.param = _PARAM
    (_f, g, _F, _G, B0_fft, T_fft), _vk_unused = f.keygen()
    h = div_zq(g, _f)  # h = g * f^-1 mod q (I-D 520); vendor vk bytes are not Falcon v1.2 format
    return (B0_fft, T_fft), h


def FalconKeygenFromPolys(f, g, F, G):
    """Not in the I-D: the same (sk, h) as FalconKeygen, rebuilt from given NTRU polynomials.
    Used for test vectors, because vendor ntru_gen draws its randomness from os.urandom."""
    fa = _vf.Falcon(n)
    fa.param = _PARAM
    (_f, _g, _F, _G, B0_fft, T_fft), _vk_unused = fa.keygen([list(f), list(g), list(F), list(G)])
    return (B0_fft, T_fft), div_zq(list(g), list(f))


def KeyGenWithPolys():
    """FalconRS.KeyGen that also returns (f, g, F, G), for test vectors."""
    fa = _vf.Falcon(n)
    fa.param = _PARAM
    (f, g, F, G, B0_fft, T_fft), _vk_unused = fa.keygen()
    h = div_zq(g, f)
    return h, (h, (B0_fft, T_fft)), (f, g, F, G)


# --- 5.5 PreSample (I-D 677-715) ---
def PreSample(sk, c, randombytes=os.urandom):
    B_hat, T = sk
    # Recover the integer row basis:
    B = [[[Round(x) for x in ifft(e)] for e in row] for row in B_hat]
    g = B[0][0]
    f = [-x for x in B[0][1]]
    G = B[1][0]
    F = [-x for x in B[1][1]]
    c = [x % q for x in c]
    c_hat = fft(c)
    F_hat = fft(F)
    f_hat = fft(f)
    t0_hat = [-(c_hat[k] * F_hat[k]) / q for k in range(n)]
    t1_hat = [(c_hat[k] * f_hat[k]) / q for k in range(n)]
    z0_hat, z1_hat = ffsampling_fft([t0_hat, t1_hat], T, sigma_min, randombytes)
    z0 = [Round(x) for x in ifft(z0_hat)]
    z1 = [Round(x) for x in ifft(z1_hat)]
    # Perform the following operations using exact integer polynomial arithmetic.
    a = poly_mul_int(z0, f)
    b = poly_mul_int(z1, F)
    u = [a[k] + b[k] for k in range(n)]
    a = poly_mul_int(z0, g)
    b = poly_mul_int(z1, G)
    v = [c[k] - a[k] - b[k] for k in range(n)]
    return (u, v)


# --- 5.6 SampleContribution (I-D 761-773) ---
def SampleContribution(randombytes=os.urandom):
    u = [0] * n
    for k in range(n):
        while True:
            z = UniformInteger(-eta_prime, eta_prime, randombytes)
            p = math.exp(-(z * z) / (2 * sigma * sigma))
            if Bernoulli(p, randombytes) == 1:
                break
        u[k] = z
    return u


# --- 5.7 FalconRS.KeyGen (I-D 799-809) ---
def KeyGen():
    sk, h = FalconKeygen()
    rvk = h
    rsk = (h, sk)
    return (rvk, rsk)


# --- 5.8 FalconRS.Sign (I-D 845-882) ---
def Sign(rsk, msg, rvks, randombytes=os.urandom, encode=False, stats=None):
    """FalconRS.Sign. With encode=True, returns EncodeSignature(...) and treats an encoding
    failure like a failed norm test (I-D 1185-1187). `stats`, if a dict, receives attempt counts.
    """
    h_signer, sk = rsk
    RL = rs.canonical_ring(rvks)
    if RL == FAIL:
        return FAIL
    h_0, h_1 = RL
    if h_signer == h_0:
        i = 0
    elif h_signer == h_1:
        i = 1
    else:
        return FAIL
    j = 1 - i
    h_j = RL[j]
    attempts = norm_fail = enc_fail = 0
    while True:
        attempts += 1
        salt = randombytes(salt_len)
        if len(salt) != salt_len:  # RNG failure MUST make the operation fail (I-D 1261-1262)
            raise RuntimeError("randomness failure")
        c = rs.hash_ring_message(salt, RL, msg)
        u_j = SampleContribution(randombytes)
        hu = rs.poly_mul_modq(h_j, u_j)
        c_prime = [(c[k] - hu[k]) % q for k in range(n)]
        u_i, v = PreSample(sk, c_prime, randombytes)
        u = [None, None]
        u[i], u[j] = u_i, u_j
        if rs.norm_sq(u[0], u[1], v) <= beta_sig_sq:
            if not encode:
                _record(stats, attempts, norm_fail, enc_fail)
                return (salt, u[0], u[1])
            enc = rs.encode_signature(salt, u[0], u[1])
            if enc != FAIL:
                _record(stats, attempts, norm_fail, enc_fail)
                return enc
            enc_fail += 1
        else:
            norm_fail += 1


def _record(stats, attempts, norm_fail, enc_fail):
    if isinstance(stats, dict):
        stats["attempts"] = attempts
        stats["norm_fail"] = norm_fail
        stats["enc_fail"] = enc_fail
