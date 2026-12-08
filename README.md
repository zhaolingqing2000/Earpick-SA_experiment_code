# Earpick-TS / Earpick-SA equation-level prototype

This Rust crate implements the signing, local verification, final verification,
R1 authentication, dormant-opening authentication, and the three public judging
predicates described in the accompanying draft. It is an experimental prototype,
not production cryptography and not a proof of the security theorems.

## Reproduce

```sh
cargo test --release
cargo run --release -- 100 data/raw_rust_100.csv
python analyze_rust.py data/raw_rust_100.csv
```

The benchmark writes a raw CSV and a matching `.environment.txt` file. It runs
five unrecorded warmups and 100 recorded trials for each signer count in
`{2, 4, 8, 16, 32, 64}`. TS and SA order alternates by trial. Seeds are fixed
in the source and recorded per row. The CSV `n` column is the signing set size
`s`; the registry contains `s+2` parties. The dealer creates a polynomial of
degree `s-1`, and the first `s` parties sign.

Each trial generates a fresh key and context before timing. The `e2e` metric
covers serial R1 generation, serial Sign2 calls (each validating the entire R1
view), combination, and final verification. It excludes key generation, network
latency, persistence, and CSV writes. The `judge_invalid` metric separately
measures public verification of one authenticated invalid R2 response and its
full R1 view. This experiment does not measure R1/R2 conflicts, fault-position
scans, batch verification, caching, or alternative authentication schemes.

## Model limits

Session state is held in memory and cannot provide crash or rollback protection.
The hash functions use separate domain tags, but this code has not been audited
for side channels, hostile serialized input, or protocol interoperability. The
test suite checks representative equations and mutations; it does not establish
non-frameability or tight threshold unforgeability. Formal claims require an
independent proof review.

The original Python/libsodium scripts are retained in `legacy_python/` for provenance. Their historical timing tables are not used as Rust results.
