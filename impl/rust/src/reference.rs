//! FalconRS implementation candidate. Imported Falcon preimage sampling is an explicit boundary.
//! MayoRS cannot be instantiated strictly from the I-D: see `mayo_blockers`.
//! FalconRS map: Table 1 parameters; Section 5.4 ring order and message hash;
//! Section 5.5 PreSample; Section 5.6 SampleContribution; Section 5.8 Sign.
//! Encoded verification and wire parsing live in `crate::falcon`.

use crate::falcon::{decode_public_key, hash_to_point, verify, N};
use ::falcon as falcon_primitive;
use shake::digest::{ExtendableOutput, Update, XofReader};
use shake::Shake256;

const Q: i64 = 12289;
// I-D Table 1: inclusive squared norm, non-signer tail cut, and Gaussian width.
const BOUND: i64 = 51_052_090;
const ETA_PRIME: i64 = 1633;
const SIGMA: f64 = 165.736617183;

/// Falcon v1.2 private polynomials and their encoded public key.
pub struct FalconKey {
    pub pk: Vec<u8>,
    f: Vec<i8>,
    g: Vec<i8>,
    big_f: Vec<i8>,
    big_g: Vec<i8>,
}

fn encode_falcon_pk(h: &[u16]) -> Vec<u8> {
    let mut pk = Vec::with_capacity(897);
    pk.push(9);
    let mut acc = 0u32;
    let mut bits = 0;
    for &value in h {
        acc = (acc << 14) | u32::from(value);
        bits += 14;
        while bits >= 8 {
            bits -= 8;
            pk.push((acc >> bits) as u8);
            acc &= (1 << bits) - 1;
        }
    }
    pk
}

fn aligned_tmp(bytes: usize) -> Vec<u64> {
    vec![0; bytes.div_ceil(8)]
}

fn as_bytes(words: &mut [u64]) -> &mut [u8] {
    // SAFETY: u64 storage meets Falcon's FFT alignment; the byte slice has
    // the same lifetime and exclusive mutable borrow as `words`.
    unsafe { core::slice::from_raw_parts_mut(words.as_mut_ptr().cast(), words.len() * 8) }
}

impl FalconKey {
    pub fn private_polys(&self) -> (&[i8], &[i8], &[i8], &[i8]) {
        (&self.f, &self.g, &self.big_f, &self.big_g)
    }

    /// Rebuild a key from the four NTRU polynomials used in the Python vectors.
    pub fn from_polys(f: &[i64], g: &[i64], big_f: &[i64], big_g: &[i64]) -> Result<Self, String> {
        let convert = |a: &[i64]| -> Result<Vec<i8>, String> {
            if a.len() != N {
                return Err("wrong Falcon key length".into());
            }
            a.iter()
                .map(|&x| i8::try_from(x).map_err(|_| "Falcon key coefficient out of range".into()))
                .collect()
        };
        let (f, g, big_f, big_g) = (convert(f)?, convert(g)?, convert(big_f)?, convert(big_g)?);
        let mut h = vec![0u16; N];
        let mut tmp = aligned_tmp(4 * N);
        if !falcon_primitive::vrfy::compute_public(&mut h, &f, &g, 9, as_bytes(&mut tmp)) {
            return Err("noninvertible Falcon private key".into());
        }
        let mut check_g = vec![0i8; N];
        if !falcon_primitive::vrfy::complete_private(
            &mut check_g,
            &f,
            &g,
            &big_f,
            9,
            as_bytes(&mut tmp),
        ) || check_g != big_g
        {
            return Err("Falcon NTRU polynomials do not match".into());
        }
        Ok(Self {
            pk: encode_falcon_pk(&h),
            f,
            g,
            big_f,
            big_g,
        })
    }

    /// Pure Rust Falcon v1.2 key generation with a caller-supplied random seed.
    pub fn generate(seed: &[u8]) -> Result<Self, String> {
        let mut rng = falcon_primitive::shake::InnerShake256Context::new();
        falcon_primitive::falcon::shake256_init_prng_from_seed(&mut rng, seed);
        let (mut f, mut g, mut big_f, mut big_g) =
            (vec![0i8; N], vec![0i8; N], vec![0i8; N], vec![0i8; N]);
        let mut h = vec![0u16; N];
        let mut tmp = aligned_tmp(falcon_primitive::falcon::falcon_tmpsize_keygen(9));
        if !falcon_primitive::keygen::keygen(
            &mut rng,
            &mut f,
            &mut g,
            &mut big_f,
            Some(&mut big_g),
            Some(&mut h),
            9,
            as_bytes(&mut tmp),
        ) {
            return Err("Falcon key generation failed".into());
        }
        Ok(Self {
            pk: encode_falcon_pk(&h),
            f,
            g,
            big_f,
            big_g,
        })
    }
}

impl FalconPreSampler for FalconKey {
    fn pre_sample(&mut self, target: &[i64], seed: &[u8]) -> Result<(Vec<i64>, Vec<i64>), String> {
        if target.len() != N || target.iter().any(|&x| !(0..Q).contains(&x)) {
            return Err("invalid Falcon preimage target".into());
        }
        let point: Vec<u16> = target.iter().map(|&x| x as u16).collect();
        let (v, u) = falcon_primitive::sign::pre_sample_once(
            &self.f,
            &self.g,
            &self.big_f,
            &self.big_g,
            &point,
            seed,
        );
        // The Falcon primitive names its outputs (s1, s2) = (v, u); the I-D's
        // PreSample returns (u_i, v), so restore that order at this boundary.
        Ok((u, v))
    }
}

/// The only Falcon procedure imported by FalconRS.Sign after key generation.
/// The backend must perform Falcon ffSampling at the I-D parameters and return
/// the **integer**, uncentered `(u_i, v)` for the supplied target.
pub trait FalconPreSampler {
    fn pre_sample(&mut self, target: &[i64], seed: &[u8]) -> Result<(Vec<i64>, Vec<i64>), String>;
}

/// Deterministic SHAKE stream for test vectors only. A real caller must supply
/// an independent cryptographically secure random source to `falcon_sign`.
pub struct TestShakeRandom(shake::Shake256Reader);

impl TestShakeRandom {
    pub fn new(seed: &[u8]) -> Self {
        let mut h = Shake256::default();
        h.update(seed);
        Self(h.finalize_xof())
    }

    pub fn bytes(&mut self, len: usize) -> Result<Vec<u8>, String> {
        let mut out = vec![0; len];
        self.0.read(&mut out);
        Ok(out)
    }
}

fn draw<R>(rng: &mut R, len: usize) -> Result<Vec<u8>, String>
where
    R: FnMut(usize) -> Result<Vec<u8>, String>,
{
    let out = rng(len)?;
    if out.len() != len {
        return Err("randomness failure".into());
    }
    Ok(out)
}

fn uniform_integer<R>(rng: &mut R) -> Result<i64, String>
where
    R: FnMut(usize) -> Result<Vec<u8>, String>,
{
    // Rejection sampling on 12 bits: 2*eta_prime+1 = 3267.
    loop {
        let b = draw(rng, 2)?;
        let x = i64::from(u16::from_le_bytes([b[0], b[1]]) & 0x0fff);
        if x < 2 * ETA_PRIME + 1 {
            return Ok(x - ETA_PRIME);
        }
    }
}

// I-D Section 5.6: sample the non-signer polynomial u_j from a centered
// discrete Gaussian of width SIGMA, conditioned on [-ETA_PRIME, ETA_PRIME].
fn sample_contribution<R>(rng: &mut R) -> Result<Vec<i64>, String>
where
    R: FnMut(usize) -> Result<Vec<u8>, String>,
{
    let mut u = Vec::with_capacity(N);
    for _ in 0..N {
        loop {
            let z = uniform_integer(rng)?;
            let p = (-(z * z) as f64 / (2.0 * SIGMA * SIGMA)).exp();
            let b = draw(rng, 8)?;
            let uniform = u64::from_le_bytes(b.try_into().unwrap()) as u128;
            let threshold = (p * (2.0_f64).powi(64)) as u128;
            if uniform < threshold {
                u.push(z);
                break;
            }
        }
    }
    Ok(u)
}

// Multiply in R_q = (Z/qZ)[x]/(x^N+1): wrapping x^N into -1 subtracts.
fn poly_mul_modq(a: &[i64], b: &[i64]) -> Vec<i64> {
    let mut out = vec![0i64; N];
    for i in 0..N {
        for j in 0..N {
            if i + j < N {
                out[i + j] += a[i] * b[j];
            } else {
                out[i + j - N] -= a[i] * b[j];
            }
        }
    }
    out.into_iter().map(|x| x.rem_euclid(Q)).collect()
}

// I-D Section 5.11.2 CompressPoly / Falcon Algorithm 17: sign bit, seven
// low magnitude bits, then unary high bits, padded with zero bits to an octet.
fn encode_component(u: &[i64]) -> Option<Vec<u8>> {
    if u.len() != N {
        return None;
    }
    let mut out = Vec::new();
    let mut acc = 0u8;
    let mut bits = 0;
    let mut put = |bit: u8| {
        acc = (acc << 1) | bit;
        bits += 1;
        if bits == 8 {
            out.push(acc);
            acc = 0;
            bits = 0;
        }
    };
    for &value in u {
        let magnitude = value.abs();
        if magnitude > 2047 {
            return None;
        }
        put(u8::from(value < 0));
        for shift in (0..7).rev() {
            put(((magnitude >> shift) & 1) as u8);
        }
        for _ in 0..(magnitude / 128) {
            put(0);
        }
        put(1);
    }
    if bits != 0 {
        out.push(acc << (8 - bits));
    }
    Some(out)
}

/// FalconRS.Sign as specified by the I-D, with Falcon's imported PreSample
/// supplied separately. Norm and encoding failures restart the whole attempt.
pub fn falcon_sign<R, P>(
    signer_pk: &[u8],
    other_pk: &[u8],
    msg: &[u8],
    rng: &mut R,
    sampler: &mut P,
) -> Result<Vec<u8>, String>
where
    R: FnMut(usize) -> Result<Vec<u8>, String>,
    P: FalconPreSampler,
{
    let (Some(_), Some(_)) = (decode_public_key(signer_pk), decode_public_key(other_pk)) else {
        return Err("invalid public key".into());
    };
    if signer_pk == other_pk {
        return Err("duplicate public keys".into());
    }
    // CanonicalRing (Section 5.4.1): signer_index is i, the other index is j.
    let (pk0, pk1, signer_index) = if signer_pk < other_pk {
        (signer_pk, other_pk, 0)
    } else {
        (other_pk, signer_pk, 1)
    };
    let h_other = decode_public_key(other_pk).unwrap();
    loop {
        let salt = draw(rng, 40)?;
        let mut input = Vec::with_capacity(40 + 2 * 897 + msg.len());
        input.extend_from_slice(&salt);
        input.extend_from_slice(pk0);
        input.extend_from_slice(pk1);
        input.extend_from_slice(msg);
        // Section 5.4.2 HashRingMessage: c = H(salt || e0 || e1 || msg).
        let c = hash_to_point(&input);
        let uj = sample_contribution(rng)?;
        let hju = poly_mul_modq(&h_other, &uj);
        let target: Vec<i64> = c
            .iter()
            .zip(hju)
            .map(|(&a, b)| (a - b).rem_euclid(Q))
            .collect();
        // A fresh 32-byte seed gives the imported Falcon sampler an independent stream.
        let sampling_seed = draw(rng, 32)?;
        let (ui, v) = sampler.pre_sample(&target, &sampling_seed)?;
        if ui.len() != N || v.len() != N {
            return Err("Falcon PreSample returned an invalid length".into());
        }
        let (u0, u1) = if signer_index == 0 {
            (&ui, &uj)
        } else {
            (&uj, &ui)
        };
        // Section 5.8 tests the integer v from PreSample, without centering it.
        let norm = u0
            .iter()
            .chain(u1)
            .chain(&v)
            .try_fold(0i64, |acc, x| acc.checked_add(x.checked_mul(*x)?));
        if !norm.is_some_and(|x| x <= BOUND) {
            continue;
        }
        let (Some(enc0), Some(enc1)) = (encode_component(u0), encode_component(u1)) else {
            continue;
        };
        let mut sig = Vec::with_capacity(1288);
        sig.push(0x39);
        sig.extend_from_slice(&salt);
        sig.extend_from_slice(&enc0);
        sig.extend_from_slice(&enc1);
        if sig.len() > 1288 {
            continue;
        }
        sig.resize(1288, 0);
        // Keep the imported primitive boundary honest: reject inconsistent output.
        if !verify(signer_pk, other_pk, msg, &sig) {
            return Err("Falcon PreSample violated its target relation".into());
        }
        return Ok(sig);
    }
}

/// Missing normative choices that prevent a strict concrete MayoRS instance.
/// The tuple `(n,m,o,k,q)=(69,69,9,9,16)` is explicitly specified by the I-D.
pub fn mayo_blockers() -> &'static [&'static str] {
    &[
        "degree-69 reduction polynomial f(z) is unspecified",
        "pk/sk seed lengths required by MayoTpdGen are unspecified",
        "EncodePublicKey length conflicts with per-vector MAYO encoding",
        "Hash and HashSeed tuple encoders conflict with their call sites",
    ]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn contribution_matches_python_drbg() {
        let mut rng = TestShakeRandom::new(&[0xa5; 32]);
        let u = sample_contribution(&mut |n| rng.bytes(n)).unwrap();
        assert_eq!(
            &u[..20],
            &[
                -11, 112, 38, -109, -368, -23, 58, -46, -168, -191, -28, -49, -16, -155, 148, 311,
                -371, -135, -66, -74
            ]
        );
        assert_eq!(u.iter().map(|x| x * x).sum::<i64>(), 13_878_133);
    }
}
