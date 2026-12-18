//! Experimental verification of FalconRS and MayoRS-RESOLVED.
//! This code is for cross-checking the Python reference, not production cryptography.
//! `falcon` contains I-D Section 5 verification, hashing, and wire decoding;
//! `reference` contains the Section 5 signing path and imported Falcon sampler.
//! `mayo` covers Appendix A with explicit RESOLVED choices where the I-D stops.

use aes::cipher::{Array, BlockCipherEncrypt, KeyInit};
use aes::Aes128;
use shake::digest::{ExtendableOutput, Update, XofReader};
use shake::Shake256;

pub mod reference;

fn xof(input: &[u8], len: usize) -> Vec<u8> {
    let mut h = Shake256::default();
    h.update(input);
    let mut r = h.finalize_xof();
    let mut out = vec![0; len];
    r.read(&mut out);
    out
}

fn unpack(input: &[u8], n: usize) -> Vec<u8> {
    (0..n)
        .map(|i| {
            if i % 2 == 0 {
                input[i / 2] & 15
            } else {
                input[i / 2] >> 4
            }
        })
        .collect()
}

fn pack(input: &[u8]) -> Vec<u8> {
    input
        .chunks(2)
        .map(|c| c[0] | (c.get(1).copied().unwrap_or(0) << 4))
        .collect()
}

pub mod falcon {
    //! I-D Sections 5.3.2 (HashToPoint), 5.4 (ring order and hash),
    //! 5.9 (Verify), and 5.11.2 (signature encoding).
    use super::xof;
    pub const N: usize = 512;
    const Q: i64 = 12289;
    // I-D Table 1: beta_sig_sq, inclusive for the squared-norm check.
    const BOUND: i64 = 51_052_090;

    pub(crate) fn hash_to_point(input: &[u8]) -> Vec<i64> {
        let mut out_len = 4 * N;
        loop {
            let stream = xof(input, out_len);
            let mut c = Vec::with_capacity(N);
            for pair in stream.chunks_exact(2) {
                let v = u16::from_be_bytes([pair[0], pair[1]]) as i64;
                if v < (65536 / Q) * Q {
                    c.push(v % Q);
                    if c.len() == N {
                        return c;
                    }
                }
            }
            out_len *= 2;
        }
    }

    pub fn decode_public_key(pk: &[u8]) -> Option<Vec<i64>> {
        // Falcon's 0x09 header (log2(n) = 9), then 512 coefficients at 14 bits each.
        if pk.len() != 897 || pk[0] != 9 {
            return None;
        }
        let mut out = Vec::with_capacity(N);
        let mut acc = 0u32;
        let mut bits = 0;
        for &b in &pk[1..] {
            acc = (acc << 8) | u32::from(b);
            bits += 8;
            if bits >= 14 {
                bits -= 14;
                let v = (acc >> bits) & 0x3fff;
                if v >= Q as u32 {
                    return None;
                }
                out.push(i64::from(v));
                acc &= (1 << bits) - 1;
            }
        }
        (out.len() == N && bits == 0).then_some(out)
    }

    // I-D Section 5.11.2 DecompressPoly / Falcon Algorithm 17: sign, seven low
    // bits, then unary high bits. Reject high > 15 and noncanonical negative zero.
    fn decode_component(enc: &[u8], start: usize) -> Option<(Vec<i64>, usize)> {
        let mut pos = start * 8;
        let mut out = Vec::with_capacity(N);
        for _ in 0..N {
            let sign = bit(enc, &mut pos)?;
            let mut low = 0;
            for _ in 0..7 {
                low = (low << 1) | bit(enc, &mut pos)?;
            }
            let mut high = 0;
            while bit(enc, &mut pos)? == 0 {
                high += 1;
                if high > 15 {
                    return None;
                }
            }
            let magnitude = 128 * high + low;
            if magnitude == 0 && sign != 0 {
                return None;
            }
            out.push(if sign == 0 { magnitude } else { -magnitude });
        }
        while !pos.is_multiple_of(8) {
            if bit(enc, &mut pos)? != 0 {
                return None;
            }
        }
        Some((out, pos / 8))
    }

    fn bit(bytes: &[u8], pos: &mut usize) -> Option<i64> {
        let b = *bytes.get(*pos / 8)?;
        let v = i64::from((b >> (7 - (*pos % 8))) & 1);
        *pos += 1;
        Some(v)
    }

    pub fn verify(pk_a: &[u8], pk_b: &[u8], msg: &[u8], sig: &[u8]) -> bool {
        // 1288 bytes and 0x39 are the I-D Table 1 / Section 5.11.2 padded format.
        if sig.len() != 1288 || sig[0] != 0x39 || pk_a == pk_b {
            return false;
        }
        // CanonicalRing (Section 5.4.1) orders encoded keys; u0/u1 follow this order.
        let (pk0, pk1) = if pk_a < pk_b {
            (pk_a, pk_b)
        } else {
            (pk_b, pk_a)
        };
        let (Some(h0), Some(h1)) = (decode_public_key(pk0), decode_public_key(pk1)) else {
            return false;
        };
        // The first compressed polynomial starts after header (1) and salt (40).
        let Some((u0, end0)) = decode_component(sig, 41) else {
            return false;
        };
        let Some((u1, end1)) = decode_component(sig, end0) else {
            return false;
        };
        if sig[end1..].iter().any(|&b| b != 0) {
            return false;
        }
        let mut norm = u0.iter().chain(&u1).map(|x| x * x).sum::<i64>();
        if norm > BOUND {
            return false;
        }
        let mut input = Vec::with_capacity(40 + pk0.len() + pk1.len() + msg.len());
        input.extend_from_slice(&sig[1..41]);
        input.extend_from_slice(pk0);
        input.extend_from_slice(pk1);
        input.extend_from_slice(msg);
        let c = hash_to_point(&input);
        let mut t = [0i64; N];
        // t = h0*u0 + h1*u1 in R_q; x^N = -1 makes wrapped products subtract.
        for (h, u) in [(&h0, &u0), (&h1, &u1)] {
            for i in 0..N {
                if h[i] == 0 {
                    continue;
                }
                for j in 0..N {
                    if i + j < N {
                        t[i + j] += h[i] * u[j];
                    } else {
                        t[i + j - N] -= h[i] * u[j];
                    }
                }
            }
        }
        for i in 0..N {
            let mut v = (c[i] - t[i]).rem_euclid(Q);
            if v > Q / 2 {
                v -= Q;
            }
            norm += v * v;
            if norm > BOUND {
                return false;
            }
        }
        true
    }
}

pub mod mayo {
    //! MayoRS with the explicit, non-normative RESOLVED choices only.
    //! I-D Appendix A: Table 2 parameters; A.2 hashing; A.5 canonical ring;
    //! A.6/A.7 signing and verification. The field and preimage operations
    //! implement the referenced MAYO round-2 Algorithms 2 and 7.
    use super::{pack, unpack, xof, Aes128, Array, BlockCipherEncrypt, KeyInit, Shake256};
    use shake::digest::{ExtendableOutput, Update, XofReader};
    const M: usize = 69;
    const N: usize = 69;
    const V: usize = 60;
    const O: usize = 9;
    const K: usize = 9;

    // Base-field multiplication in GF(16) = GF(2)[x]/(x^4 + x + 1); 0x13
    // encodes that modulus. This is distinct from the degree-69 reduction below.
    fn mul(mut a: u8, mut b: u8) -> u8 {
        let mut r = 0;
        for _ in 0..4 {
            if b & 1 != 0 {
                r ^= a;
            }
            b >>= 1;
            a <<= 1;
            if a & 16 != 0 {
                a ^= 0x13;
            }
        }
        r
    }

    // `full` stores m coordinate matrices as [alpha][row][col], each n by n.
    fn matrix_idx(alpha: usize, row: usize, col: usize) -> usize {
        (alpha * N + row) * N + col
    }

    struct Drbg(shake::Shake256Reader);
    impl Drbg {
        fn new(seed: &[u8]) -> Self {
            let mut h = Shake256::default();
            h.update(seed);
            Self(h.finalize_xof())
        }
        fn bytes(&mut self, n: usize) -> Vec<u8> {
            let mut out = vec![0; n];
            self.0.read(&mut out);
            out
        }
        fn vector(&mut self, n: usize) -> Vec<u8> {
            unpack(&self.bytes(n.div_ceil(2)), n)
        }
    }

    fn expand_p12(seed_pk: &[u8]) -> Vec<u8> {
        let cipher = Aes128::new(&Array::from(<[u8; 16]>::try_from(seed_pk).unwrap()));
        let p1_entries = V * (V + 1) / 2;
        let p2_entries = V * O;
        let p1_len = (p1_entries * M).div_ceil(2);
        let p2_len = (p2_entries * M).div_ceil(2);
        let mut expanded = vec![0u8; p1_len + p2_len];
        for (ctr, block) in expanded.chunks_mut(16).enumerate() {
            let mut b = Array::from((ctr as u128).to_be_bytes());
            cipher.encrypt_block(&mut b);
            block.copy_from_slice(&b[..block.len()]);
        }
        let mut full = vec![0u8; M * N * N];
        let p1 = unpack(&expanded[..p1_len], p1_entries * M);
        let p2 = unpack(&expanded[p1_len..], p2_entries * M);
        let mut entry = 0;
        for i in 0..V {
            for j in i..V {
                for alpha in 0..M {
                    full[matrix_idx(alpha, i, j)] = p1[entry * M + alpha];
                }
                entry += 1;
            }
        }
        entry = 0;
        for i in 0..V {
            for j in 0..O {
                for alpha in 0..M {
                    full[matrix_idx(alpha, i, V + j)] = p2[entry * M + alpha];
                }
                entry += 1;
            }
        }
        full
    }

    fn public_matrices(pk: &[u8]) -> Option<Vec<u8>> {
        if pk.len() != 1569 || pk[pk.len() - 1] >> 4 != 0 {
            return None;
        }
        let mut full = expand_p12(&pk[..16]);
        let p3 = unpack(&pk[16..], O * (O + 1) / 2 * M);
        let mut entry = 0;
        for i in 0..O {
            for j in i..O {
                for alpha in 0..M {
                    full[matrix_idx(alpha, V + i, V + j)] = p3[entry * M + alpha];
                }
                entry += 1;
            }
        }
        Some(full)
    }

    /// Deterministic key generation for cross-validation; `seed` initializes the test DRBG.
    pub fn keygen(seed: &[u8]) -> (Vec<u8>, Vec<u8>) {
        let mut rng = Drbg::new(seed);
        let sk = rng.bytes(24);
        (public_from_secret(&sk), sk)
    }

    pub fn public_from_secret(sk: &[u8]) -> Vec<u8> {
        assert_eq!(sk.len(), 24);
        let expansion = xof(sk, 16 + V * O / 2);
        let seed_pk = &expansion[..16];
        let oil = unpack(&expansion[16..], V * O);
        let p12 = expand_p12(seed_pk);
        let mut p3 = Vec::with_capacity(O * (O + 1) / 2 * M);
        for i in 0..O {
            for j in i..O {
                for alpha in 0..M {
                    let f = |a: usize, b: usize| -> u8 {
                        let mut value = 0;
                        for row in 0..V {
                            let mut inner = p12[matrix_idx(alpha, row, V + b)];
                            for col in 0..V {
                                inner ^= mul(p12[matrix_idx(alpha, row, col)], oil[col * O + b]);
                            }
                            value ^= mul(oil[row * O + a], inner);
                        }
                        value
                    };
                    p3.push(if i == j { f(i, j) } else { f(i, j) ^ f(j, i) });
                }
            }
        }
        let mut pk = seed_pk.to_vec();
        pk.extend_from_slice(&pack(&p3));
        pk
    }

    fn secret_matrices(sk: &[u8]) -> (Vec<u8>, Vec<u8>, Vec<u8>) {
        let expansion = xof(sk, 16 + V * O / 2);
        let oil = unpack(&expansion[16..], V * O);
        let p12 = expand_p12(&expansion[..16]);
        let mut lmat = vec![0u8; M * V * O];
        for alpha in 0..M {
            for row in 0..V {
                for col in 0..O {
                    let mut v = p12[matrix_idx(alpha, row, V + col)];
                    for t in 0..V {
                        v ^= mul(
                            p12[matrix_idx(alpha, row, t)] ^ p12[matrix_idx(alpha, t, row)],
                            oil[t * O + col],
                        );
                    }
                    lmat[(alpha * V + row) * O + col] = v;
                }
            }
        }
        (oil, p12, lmat)
    }

    // Multiplication by z in GF(16)[z]/(f). RESOLVED chooses
    // f(z) = z^69 + 13z^2 + 2z + 1, so z^69 = 13z^2 + 2z + 1.
    fn mul_z(y: &[u8; M]) -> [u8; M] {
        let mut out = [0; M];
        out[1..].copy_from_slice(&y[..M - 1]);
        let top = y[M - 1];
        out[0] ^= top;
        out[1] ^= mul(top, 2);
        out[2] ^= mul(top, 13);
        out
    }

    // Evaluate the I-D's P_star(s): fold the k(k+1)/2 quadratic blocks
    // into GF(16)[z]/(f), including both cross terms when i != j.
    // Each next block advances the power z^ell with mul_z.
    fn p_star(p: &[u8], s: &[u8]) -> [u8; M] {
        let mut y = [0u8; M];
        let mut l = 0;
        for i in 0..K {
            for j in (i..K).rev() {
                let mut u = [0u8; M];
                for alpha in 0..M {
                    let mut sum = 0;
                    for row in 0..N {
                        let si = s[i * N + row];
                        let sj = s[j * N + row];
                        for col in 0..N {
                            let a = p[matrix_idx(alpha, row, col)];
                            sum ^= mul(mul(si, a), s[j * N + col]);
                            if i != j {
                                sum ^= mul(mul(sj, a), s[i * N + col]);
                            }
                        }
                    }
                    u[alpha] = sum;
                }
                for _ in 0..l {
                    u = mul_z(&u);
                }
                for alpha in 0..M {
                    y[alpha] ^= u[alpha];
                }
                l += 1;
            }
        }
        y
    }

    // MAYO round-2 Algorithm 2: solve A*x = target over GF(16) by echelon
    // reduction of A*x' = target - A*random, then return x = x' + random.
    fn sample_solution(a: &[u8], target: &[u8; M], random: &[u8]) -> Option<Vec<u8>> {
        let cols = K * O;
        let mut x = random.to_vec();
        let mut b = vec![0u8; M * (cols + 1)];
        for row in 0..M {
            let mut value = target[row];
            for col in 0..cols {
                let coefficient = a[row * cols + col];
                b[row * (cols + 1) + col] = coefficient;
                value ^= mul(coefficient, random[col]);
            }
            b[row * (cols + 1) + cols] = value;
        }
        let mut pivot_row = 0;
        let mut pivot_col = 0;
        while pivot_row < M && pivot_col < cols {
            let next = (pivot_row..M).find(|&r| b[r * (cols + 1) + pivot_col] != 0);
            let Some(next) = next else {
                pivot_col += 1;
                continue;
            };
            for c in 0..=cols {
                b.swap(pivot_row * (cols + 1) + c, next * (cols + 1) + c);
            }
            let v = b[pivot_row * (cols + 1) + pivot_col];
            let inv = (1..16).find(|&z| mul(v, z) == 1).unwrap();
            for c in 0..=cols {
                b[pivot_row * (cols + 1) + c] = mul(b[pivot_row * (cols + 1) + c], inv);
            }
            for row in (pivot_row + 1)..M {
                let factor = b[row * (cols + 1) + pivot_col];
                for c in 0..=cols {
                    b[row * (cols + 1) + c] ^= mul(factor, b[pivot_row * (cols + 1) + c]);
                }
            }
            pivot_row += 1;
            pivot_col += 1;
        }
        // A zero final coefficient row means rank(A) < m; MAYO rejects it
        // even if the augmented system happens to have a solution.
        if b[(M - 1) * (cols + 1)..(M - 1) * (cols + 1) + cols]
            .iter()
            .all(|&v| v == 0)
        {
            return None;
        }
        // Only pivot columns are corrected; free columns keep `random`'s values.
        let mut y: Vec<u8> = (0..M).map(|row| b[row * (cols + 1) + cols]).collect();
        for row in (0..M).rev() {
            let col = (0..cols).find(|&c| b[row * (cols + 1) + c] != 0)?;
            let factor = y[row];
            x[col] ^= factor;
            for r in 0..M {
                y[r] ^= mul(factor, b[r * (cols + 1) + col]);
            }
        }
        Some(x)
    }

    // MayoPreSmp (I-D A.3): sample vinegar blocks, build A*x = y for the
    // oil coordinates, then assemble each s_i = (v_i + O*x_i) || x_i.
    fn presample(
        p1: &[u8],
        lmat: &[u8],
        oil: &[u8],
        target: &[u8],
        rng: &mut Drbg,
    ) -> Option<Vec<u8>> {
        // MAYO round-2 Algorithm 7 permits ctr = 0..255: at most 256 attempts.
        for _ in 0..256 {
            let vs: Vec<Vec<u8>> = (0..K).map(|_| rng.vector(V)).collect();
            let r = rng.vector(K * O);
            let mut ms = vec![0u8; K * M * O];
            let mut vp = vec![0u8; K * M * V];
            for i in 0..K {
                for alpha in 0..M {
                    for col in 0..O {
                        let mut sum = 0;
                        for row in 0..V {
                            sum ^= mul(vs[i][row], lmat[(alpha * V + row) * O + col]);
                        }
                        ms[(i * M + alpha) * O + col] = sum;
                    }
                    for col in 0..V {
                        let mut sum = 0;
                        for row in 0..V {
                            sum ^= mul(vs[i][row], p1[matrix_idx(alpha, row, col)]);
                        }
                        vp[(i * M + alpha) * V + col] = sum;
                    }
                }
            }
            let mut a = vec![0u8; M * K * O];
            let mut y: [u8; M] = target.try_into().unwrap();
            let mut l = 0;
            for i in 0..K {
                for j in (i..K).rev() {
                    let mut u = [0u8; M];
                    for alpha in 0..M {
                        let mut value = 0;
                        for col in 0..V {
                            value ^= mul(vp[(i * M + alpha) * V + col], vs[j][col]);
                            if i != j {
                                value ^= mul(vp[(j * M + alpha) * V + col], vs[i][col]);
                            }
                        }
                        u[alpha] = value;
                    }
                    for _ in 0..l {
                        u = mul_z(&u);
                    }
                    for alpha in 0..M {
                        y[alpha] ^= u[alpha];
                    }
                    for (pass, (which, source)) in [(i, j), (j, i)].into_iter().enumerate() {
                        if pass == 1 && i == j {
                            break;
                        }
                        for col in 0..O {
                            let mut column = [0u8; M];
                            for alpha in 0..M {
                                column[alpha] = ms[(source * M + alpha) * O + col];
                            }
                            for _ in 0..l {
                                column = mul_z(&column);
                            }
                            for alpha in 0..M {
                                a[alpha * K * O + which * O + col] ^= column[alpha];
                            }
                        }
                    }
                    l += 1;
                }
            }
            let Some(x) = sample_solution(&a, &y, &r) else {
                continue;
            };
            let mut s = vec![0u8; K * N];
            for i in 0..K {
                for row in 0..V {
                    let mut value = vs[i][row];
                    for col in 0..O {
                        value ^= mul(oil[row * O + col], x[i * O + col]);
                    }
                    s[i * N + row] = value;
                }
                s[i * N + V..(i + 1) * N].copy_from_slice(&x[i * O..(i + 1) * O]);
            }
            return Some(s);
        }
        None
    }

    /// I-D A.6 MayoRS.Sign. `i` is the signer in canonical key order; `j=1-i`.
    /// The signer chooses random `t`, closes the chain at its own index with
    /// MayoPreSmp, and encodes `u0 || u1 || salt || seed` (A.9). If `j=0`, derive `seed`
    /// before `c_j`; if `i=0`, derive it before `c_i`. Thus verification follows
    /// seed -> c0 -> c1 -> seed. Salt enters c0; ring and message enter the
    /// other hash context. Tuple-form hash dispatch is a RESOLVED choice.
    /// `random_seed` initializes a test-only SHAKE stream; the secret seed is 24 bytes.
    pub fn sign(sk: &[u8], other_pk: &[u8], msg: &[u8], random_seed: &[u8]) -> Option<Vec<u8>> {
        if sk.len() != 24 || other_pk.len() != 1569 {
            return None;
        }
        let my_pk = public_from_secret(sk);
        if my_pk == other_pk {
            return None;
        }
        let (pk0, pk1, i) = if my_pk.as_slice() < other_pk {
            (&my_pk[..], other_pk, 0)
        } else {
            (other_pk, &my_pk[..], 1)
        };
        let j = 1 - i;
        let mut rng = Drbg::new(random_seed);
        let salt = rng.bytes(24);
        let t = rng.vector(M);
        let mut ctx = Vec::new();
        ctx.push(j as u8);
        ctx.extend_from_slice(pk0);
        ctx.extend_from_slice(pk1);
        ctx.extend_from_slice(&pack(&t));
        ctx.extend_from_slice(msg);
        let mut seed = Vec::new();
        if j == 0 {
            seed = xof(&ctx, 32);
            ctx.clear();
            ctx.push(0);
            ctx.extend_from_slice(&seed);
            ctx.extend_from_slice(&salt);
        }
        let cj = unpack(&xof(&ctx, M.div_ceil(2)), M);
        let uj = rng.vector(K * N);
        let other = public_matrices(other_pk)?;
        let pju = p_star(&other, &uj);
        let x: Vec<u8> = cj.iter().zip(pju).map(|(&a, b)| a ^ b).collect();
        ctx.clear();
        ctx.push(i as u8);
        ctx.extend_from_slice(pk0);
        ctx.extend_from_slice(pk1);
        ctx.extend_from_slice(&pack(&x));
        ctx.extend_from_slice(msg);
        if i == 0 {
            seed = xof(&ctx, 32);
            ctx.clear();
            ctx.push(0);
            ctx.extend_from_slice(&seed);
            ctx.extend_from_slice(&salt);
        }
        let ci = unpack(&xof(&ctx, M.div_ceil(2)), M);
        let target: Vec<u8> = t.iter().zip(ci).map(|(&a, b)| a ^ b).collect();
        let (oil, p1, lmat) = secret_matrices(sk);
        let ui = presample(&p1, &lmat, &oil, &target, &mut rng)?;
        let (u0, u1) = if i == 0 { (ui, uj) } else { (uj, ui) };
        let mut sig = pack(&[u0, u1].concat());
        sig.extend_from_slice(&salt);
        sig.extend_from_slice(&seed);
        Some(sig)
    }

    /// I-D A.7: recompute c0, then c1, then the expected seed in canonical order.
    pub fn verify(pk_a: &[u8], pk_b: &[u8], msg: &[u8], sig: &[u8]) -> bool {
        if sig.len() != K * N + 24 + 32 || pk_a == pk_b {
            return false;
        }
        // CanonicalRing (A.5): bytewise key order also fixes u0/u1 positions.
        let (pk0, pk1) = if pk_a < pk_b {
            (pk_a, pk_b)
        } else {
            (pk_b, pk_a)
        };
        let (Some(p0), Some(p1)) = (public_matrices(pk0), public_matrices(pk1)) else {
            return false;
        };
        let u = unpack(&sig[..K * N], 2 * K * N);
        let (u0, u1) = u.split_at(K * N);
        let salt = &sig[K * N..K * N + 24];
        let seed = &sig[K * N + 24..];
        let mut seed_ctx = Vec::with_capacity(57);
        seed_ctx.push(0);
        seed_ctx.extend_from_slice(seed);
        seed_ctx.extend_from_slice(salt);
        let c0 = unpack(&xof(&seed_ctx, M.div_ceil(2)), M);
        let p0u = p_star(&p0, u0);
        let x: Vec<u8> = c0.iter().zip(p0u).map(|(&a, b)| a ^ b).collect();
        let mut ctx = Vec::with_capacity(1 + 2 * 1569 + 35 + msg.len());
        ctx.push(1);
        ctx.extend_from_slice(pk0);
        ctx.extend_from_slice(pk1);
        ctx.extend_from_slice(&pack(&x));
        ctx.extend_from_slice(msg);
        let c1 = unpack(&xof(&ctx, M.div_ceil(2)), M);
        let p1u = p_star(&p1, u1);
        let x: Vec<u8> = c1.iter().zip(p1u).map(|(&a, b)| a ^ b).collect();
        ctx.clear();
        ctx.push(0);
        ctx.extend_from_slice(pk0);
        ctx.extend_from_slice(pk1);
        ctx.extend_from_slice(&pack(&x));
        ctx.extend_from_slice(msg);
        xof(&ctx, 32) == seed
    }
}

#[cfg(test)]
mod tests {
    use super::{falcon, mayo, reference};
    use serde_json::Value;

    type Verifier = fn(&[u8], &[u8], &[u8], &[u8]) -> bool;

    fn vector_test(data: &str, verify: Verifier) {
        let v: Value = serde_json::from_str(data).unwrap();
        let keys: Vec<Vec<u8>> = v["keys"]
            .as_array()
            .unwrap()
            .iter()
            .map(|k| hex::decode(k["pk"].as_str().unwrap()).unwrap())
            .collect();
        for (valid, want) in [("valid", true), ("invalid", false)] {
            for (i, case) in v[valid].as_array().unwrap().iter().enumerate() {
                let order = case["ring_order"].as_array().unwrap();
                let a = order[0].as_u64().unwrap() as usize;
                let b = order[1].as_u64().unwrap() as usize;
                let msg = hex::decode(case["msg"].as_str().unwrap()).unwrap();
                let sig = hex::decode(case["sig"].as_str().unwrap()).unwrap();
                assert_eq!(verify(&keys[a], &keys[b], &msg, &sig), want, "{valid} #{i}");
                assert_eq!(
                    verify(&keys[b], &keys[a], &msg, &sig),
                    want,
                    "reverse {valid} #{i}"
                );
            }
        }
    }

    #[test]
    fn python_falcon_vectors() {
        vector_test(include_str!("../../vectors/falconrs.json"), falcon::verify);
    }

    #[test]
    fn pure_rust_falcon_sign_both_positions() {
        let v: Value = serde_json::from_str(include_str!("../../vectors/falconrs.json")).unwrap();
        let mut keys: Vec<reference::FalconKey> = v["keys"]
            .as_array()
            .unwrap()
            .iter()
            .map(|k| {
                let poly = |name: &str| -> Vec<i64> {
                    k[name]
                        .as_array()
                        .unwrap()
                        .iter()
                        .map(|x| x.as_i64().unwrap())
                        .collect()
                };
                let key = reference::FalconKey::from_polys(
                    &poly("f"),
                    &poly("g"),
                    &poly("F"),
                    &poly("G"),
                )
                .unwrap();
                assert_eq!(hex::encode(&key.pk), k["pk"].as_str().unwrap());
                key
            })
            .collect();
        for signer in 0..2 {
            let (mine, other) = if signer == 0 {
                let (left, right) = keys.split_at_mut(1);
                (&mut left[0], &right[0])
            } else {
                let (left, right) = keys.split_at_mut(1);
                (&mut right[0], &left[0])
            };
            let my_pk = mine.pk.clone();
            let mut rng = reference::TestShakeRandom::new(&[signer as u8; 32]);
            let sig = reference::falcon_sign(
                &my_pk,
                &other.pk,
                b"pure Rust reference",
                &mut |n| rng.bytes(n),
                mine,
            )
            .unwrap();
            assert!(falcon::verify(
                &my_pk,
                &other.pk,
                b"pure Rust reference",
                &sig
            ));
            assert!(!falcon::verify(&my_pk, &other.pk, b"tampered", &sig));
        }
    }

    #[test]
    fn python_mayo_resolved_vectors() {
        vector_test(include_str!("../../vectors/mayors.json"), mayo::verify);
    }

    #[test]
    fn rust_mayo_sign_python_vectors() {
        let v: Value = serde_json::from_str(include_str!("../../vectors/mayors.json")).unwrap();
        let keys: Vec<(Vec<u8>, Vec<u8>)> = v["keys"]
            .as_array()
            .unwrap()
            .iter()
            .map(|k| {
                let seed = hex::decode(k["seed"].as_str().unwrap()).unwrap();
                let (pk, sk) = mayo::keygen(&seed);
                assert_eq!(hex::encode(&pk), k["pk"].as_str().unwrap());
                (pk, sk)
            })
            .collect();
        for (i, case) in v["valid"].as_array().unwrap().iter().enumerate() {
            let signer = case["signer"].as_u64().unwrap() as usize;
            let msg = hex::decode(case["msg"].as_str().unwrap()).unwrap();
            let seed = hex::decode(case["seed"].as_str().unwrap()).unwrap();
            let sig = mayo::sign(&keys[signer].1, &keys[1 - signer].0, &msg, &seed).unwrap();
            assert_eq!(
                hex::encode(&sig),
                case["sig"].as_str().unwrap(),
                "signature #{i}"
            );
            assert!(mayo::verify(&keys[0].0, &keys[1].0, &msg, &sig));
        }
    }
}
