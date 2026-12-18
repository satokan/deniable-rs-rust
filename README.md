# Experimental FalconRS and MayoRS-RESOLVED in Rust

This repository is a research implementation for
[`draft-hashimoto-cfrg-deniable-sigs-00`](https://datatracker.ietf.org/doc/draft-hashimoto-cfrg-deniable-sigs/00/).
It contains a **FalconRS implementation candidate** and a **local MayoRS-RESOLVED
profile**. Passing signatures and tests do not establish full I-D conformance,
interoperability with the authors' intended MayoRS, or the security claims of the
referenced paper. It is not a production cryptographic library.

## Sources and what was taken from each

| Source | Role in this implementation |
| --- | --- |
| [I-D `-00`, 16 December 2026](https://datatracker.ietf.org/doc/draft-hashimoto-cfrg-deniable-sigs/00/) | Main specification being implemented. Section 5 supplies FalconRS parameters, canonical ring order, ring and message hash, contribution and preimage sampling, signing, verification, and wire encoding. Appendix A supplies the corresponding MayoRS structure and the fixed `(n,m,o,k,q)=(69,69,9,9,16)` parameters. This code targets **this version**, not future revisions. |
| [Falcon specification v1.2](https://falcon-sign.info/falcon.pdf) | Falcon key generation, FFT sampling, hash to point, public-key format, and coefficient compression imported by the I-D. The ring-signature norm bound and ring binding come from the I-D instead of ordinary Falcon signing. |
| [`falcon-rs` v0.3.1](https://github.com/lattice-safe/falcon-rs/tree/v0.3.1) | MIT-licensed Rust source copied into [`impl/rust/vendor/falcon-round3/`](impl/rust/vendor/falcon-round3/). The local `src/sign.rs` extension exposes one preimage sample before Falcon's ordinary norm test; FalconRS applies its own three-polynomial bound. See [`LOCAL_CHANGES.md`](impl/rust/vendor/falcon-round3/LOCAL_CHANGES.md) and the retained upstream [`LICENSE`](impl/rust/vendor/falcon-round3/LICENSE). This is a reused cryptographic component, not an independent Falcon implementation. |
| [MAYO round-2 specification](https://pqmayo.org/assets/specs/mayo-round2.pdf) | GF(16), compact-key expansion, quadratic-map evaluation, and the vinegar/oil linear-system method for preimage sampling (notably Algorithms 2 and 7). The I-D cites this round-2 specification; its published parameter sets do not fix a degree-69 `f(z)` for the I-D's MayoRS. |
| [KNTW25 paper](https://eprint.iacr.org/2025/1090) | Background and comparison for FalconRS Algorithm 11 and MayoRS. We also examined a user-provided full version dated 27 August 2025. The paper does not supply the missing byte-level choices for this MayoRS profile. RingXKEM is a protocol using ring signatures; this repository implements ring-signature candidates, not RingXKEM. |
| [`tprest/falcon.py` at `5145a818`](https://github.com/tprest/falcon.py/commit/5145a818) | MIT-licensed Falcon routines used **only by the Python cross-check**, under [`vendor/falcon.py/`](vendor/falcon.py/). They are not called by the Rust executable. Trailing whitespace in one copied file was normalized for the Git diff check. |

Local source snapshots used for the comparison were pinned by SHA-256: I-D `-00`
text `66a13840d1318adae71285a015a66c952afe217adbc299095bdbf894614944af`,
Falcon v1.2 PDF `f887f3f9f367c664fb36639a830bf24390f19b3505abeac2e2c076fd1ad6c6f3`,
MAYO round-2 PDF `4a3b4e5bcaff7f1848ede566574239792598c81093b0674bf7d92318c72236bb`,
and the 27 August 2025 KNTW25 PDF
`99f38de73a7115f0699a88b24fa5633a7923445753aa806901d5bd89cdc45bc9`.
The PDF files are not part of this repository.

The locally written Rust code is in [`impl/rust/src/`](impl/rust/src/): `lib.rs`
contains verification and MayoRS-RESOLVED; `reference.rs` contains FalconRS signing
and key generation; `main.rs` is a deterministic test CLI. The Python cross-check
and vectors are under [`impl/`](impl/).

## What `MayoRS-RESOLVED` means

The I-D and its cited MAYO round-2 specification do not determine a runnable,
interoperable MayoRS instance from their text alone. This project made the
following **local, non-normative** choices:

| Item | Local choice | Why it matters |
| --- | --- | --- |
| Public/secret seed sizes | 16/24 bytes | Needed for key generation; not both fixed for this profile by the I-D. |
| Degree-69 reduction polynomial | `f(z)=z^69+13z²+2z+1` over GF(16) | Determines the MAYO whipping map. It was selected locally, not supplied by the authors. Its algebraic checks do not establish the paper's security estimate. |
| Matrix packing | Contiguous low/high nibble packing for P1, P2, P3 | Matches the I-D's 1569-byte compact key length; a literal per-vector MAYO round-2 encoding gives 1591 bytes and a different expanded public map. |
| `Hash`/`HashSeed` encoding | Select encoder by tuple shape | The I-D's named encoder definitions conflict with their call sites; the local rule follows the call-site tuple forms and correctness discussion. |

The five I-D parameters `(n,m,o,k,q)` were **not** changed to make signing work.
Python/Rust agreement below establishes consistency under these shared choices,
not agreement with an author implementation. Author clarification and test vectors
are needed before claiming that this is the intended MayoRS.

## Build and reproduce

```sh
cargo test --release --manifest-path impl/rust/Cargo.toml
cargo build --release --manifest-path impl/rust/Cargo.toml
```

The Rust tests use the included positive and negative vectors. For the independent
Python↔Rust cross-check:

```sh
python3 -m venv .venv
.venv/bin/python -m pip install -r requirements-validation.txt
.venv/bin/python -I impl/cross_check_rust.py
```

The recorded local run in [`impl/cross_check_rust.out`](impl/cross_check_rust.out)
accepted the four valid FalconRS and four valid MayoRS Python vectors and rejected
the five/four invalid vectors. Fresh signatures passed Python→Rust and Rust→Python
verification: FalconRS 4/4 and 10/10, MayoRS 10/10 and 10/10. These are small
functional checks, not a statistical, side-channel, or security assessment.
The JSON vectors contain generated private **test** keys; they are not operational keys.

The CLI's supplied seeds are for repeatable testing; it is not a safe signing API.
MayoRS arithmetic has not been made constant-time, and the Rust Falcon component
and local modifications have not received a security audit. The Rust executable
does not invoke the Python code or a C cryptographic implementation at runtime;
transitive Rust dependencies can use `libc` for OS services, and the Rust sources
contain `unsafe` code.

## License

The locally written code is released under the [MIT License](LICENSE). Vendored
Falcon Rust and Python source retains its own MIT notices. The linked I-D,
specifications, and paper are references and are not redistributed here.
