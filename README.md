# Earpick-TS / Earpick-SA equation-level prototype

This Rust crate implements the signing, local verification, final verification,
R1 authentication, dormant-opening authentication, and public judging of
invalid R2 responses, same-view conflicts, and cross-view conflicts described
in the accompanying draft. It is an experimental prototype,
not production cryptography and not a proof of the security theorems.

## Reproduce

```sh
cargo test --release
cargo run --release -- 100 data/raw_rust_100.csv
python analyze_rust.py data/raw_rust_100.csv
```

For the four-mode authentication comparison, run:

```sh
cargo run --release --bin alternatives -- 100 data/raw_auth_comparison_100.csv
python analyze_alternatives.py data/raw_auth_comparison_100.csv
```

The benchmark writes a raw CSV and a matching `.environment.txt` file. It runs
five unrecorded warmups and 100 recorded trials for each signer count in
`{2, 4, 8, 16, 32, 64}`. The two-mode TS/SA order alternates by trial; the
four-mode comparison rotates all modes. Seeds are fixed
in the source and recorded per row. The CSV `n` column is the signing set size
`s`; the registry contains `s+2` parties. The dealer creates a polynomial of
degree `s-1`, and the first `s` parties sign.

Each trial generates a fresh key and context before timing. The `e2e` metric
covers serial R1 generation, serial Sign2 calls (each validating the entire R1
view), combination, and final verification. It excludes key generation, network
latency, persistence, and CSV writes. The `judge_invalid` metric separately
measures public verification of one authenticated invalid R2 response and its
full R1 view. The two-mode experiment does not measure R1/R2 conflicts,
fault-position scans, batch verification, or caching. The four-mode comparison
adds SH and EP as described below.

## Model limits

Session state is held in memory and cannot provide crash or rollback protection.
The hash functions use separate domain tags, but this code has not been audited
for side channels, hostile serialized input, or protocol interoperability. The
test suite checks representative equations and mutations; it does not establish
non-frameability or tight threshold unforgeability. Formal claims require an
independent proof review.

The original Python/libsodium scripts are retained in `legacy_python/` for provenance. Their historical timing tables are not used as Rust results.

## Schnorr authentication baselines

The separate `alternatives` binary compares the original TS, Earpick-SA (SA),
share-key Schnorr (SH), and ephemeral-key Schnorr (EP) in one rotating serial
schedule. SH uses the registered signing share for a Schnorr signature on the
same context-, view-, branch-, challenge-, and response-bound R2 payload. EP
samples a one-time Schnorr key, adds its 32-byte public point to R1, binds
that point into the R1 DLEQ challenge, and signs the same R2 payload with the
one-time secret. Both variants verify their Schnorr authenticator before
judging a deliberately invalid signed response. All four modes use the same
dealer, group, signer sets, warmup count, sample count, seed schedule, and
final signature verification. The benchmark records per-trial R1, R2,
combination/verification, end-to-end, and public-judging times.

These are equation-level comparison implementations, not independent
security proofs. SH reuses a long-term signing share for protocol-message
authentication; EP introduces an additional one-time public key. Neither
variant has been proved to satisfy Earpick-SA's non-frameability game here.
The signed invalid R2 used for judging is constructed with the signing key
as a controlled benchmark input. The code does not model an adversarial
transport, persistent key erasure, network fan-out, or crash recovery. The
prototype uses a fixed hash-derived second base across benchmark trials; keys,
contexts, and signing randomness are fresh per trial.

The committed four-mode CSV has 11,400 rows. Its SHA-256 checksum is
`602cbfe4284a307c95986ec5654b556f6d75a6908ce43d3ee8e436d576a1632a`.
The analyzer checks the trial schedule and timing decomposition before
producing the accompanying JSON summary.
