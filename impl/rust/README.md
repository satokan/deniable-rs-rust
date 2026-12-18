# Pure Rust implementation candidates for the I-D

This crate contains a FalconRS implementation candidate for `draft-hashimoto-cfrg-deniable-sigs-00` and a local MayoRS-RESOLVED profile. The latter fills choices absent or inconsistent in the I-D; it is not a verified implementation of the authors' intended MayoRS. Cryptographic operations are written in Rust without calling a C cryptographic implementation or Python at runtime. Python is used only as an independent cross-check. Transitive Rust dependencies use `libc` for OS services, and the vendored Falcon crate and this crate contain `unsafe` Rust. Neither candidate is a production cryptographic library.

## Scope

- **FalconRS:** Rust key generation, single-attempt Falcon preimage sampling, ring contribution sampling, canonical ring binding, signature encoding, signing and verification. Falcon's low-level routines come from the MIT-licensed `falcon-rs` 0.3.1 source copied into `vendor/falcon-round3/`. The local source-code change exposes a single preimage sample without Falcon's ordinary two-polynomial norm test, so the I-D's three-polynomial norm test can be applied by the ring signer. See [`vendor/falcon-round3/LOCAL_CHANGES.md`](vendor/falcon-round3/LOCAL_CHANGES.md).
- **MayoRS:** Rust key generation, signing and verification with the explicit `RESOLVED` choices also used by the Python implementation. The five values `(n,m,o,k,q)=(69,69,9,9,16)` come directly from the I-D; they were not chosen to make the code run. The extra choices are `pk_seed_bytes=16`, `sk_seed_bytes=24`, `f(z)=z^69+13z²+2z+1` over F16, contiguous nibble packing, and hash encoding selected by tuple form. These choices are **not** fixed by the I-D. This is a proposed concrete profile for author review, not a claim of I-D conformance or of the paper's security level.

The `*-keygen` and `*-sign` CLI commands take deterministic seeds for repeatable cross-checks. They are not an operational randomness API. The MayoRS finite-field and elimination code has not been made constant time. The Rust Falcon dependency has not been audited here.

## Reproduce

```sh
cd draft-hashimoto-cfrg-deniable-sigs
cargo test --release --manifest-path impl/rust/Cargo.toml
cargo build --release --manifest-path impl/rust/Cargo.toml
impl/.venv/bin/python -I impl/cross_check_rust.py
```

`impl/cross_check_rust.out` records the latest Python↔Rust result. Neither the executable nor the cross-check script invokes the C artifact.
