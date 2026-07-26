# Contributing to Veil

Thanks for considering contributing. This document covers how the
project is organized, what's expected in a pull request, and where to
start.

## Before you start

- Read [`README.md`](README.md) for what Veil is and isn't.
- Read [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md) for how the crates
  fit together and why the boundaries are where they are.
- Read [`docs/THREAT_MODEL.md`](docs/THREAT_MODEL.md) before touching
  anything cryptographic — know what property you're preserving (or
  fixing) before changing code that affects it.
- Check [`docs/ROADMAP.md`](docs/ROADMAP.md) for what's already planned,
  in progress, or **deliberately deferred**. Some obvious-looking
  improvements (Sphinx-style padding, QUIC transport) are deferred on
  purpose, with reasons written down — read that section before
  attempting one of those as a first contribution.

## Development setup

```bash
git clone https://github.com/sambhavdwivediofficial/ORF-Veil.git
cd ORF-Veil
./scripts/setup-dev.sh
```

Or manually:

```bash
cargo build --workspace
cargo test --workspace
```

## Before opening a pull request

Run the same checks CI runs, locally, first:

```bash
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo build --workspace --all-targets
cargo test --workspace
```

A PR that fails any of these will fail CI. Running them locally first is
faster for everyone.

## What a good PR looks like here

- **One logical change per PR.** A crypto change and an unrelated CLI
  argument-parsing fix belong in separate PRs, even if you touched both
  in the same session.
- **Tests for behavior, not just for coverage.** If you fix a bug, add a
  test that would have failed before your fix. If you add a feature, add
  a test that exercises it the way a real caller would — prefer a real
  socket/integration-style test over a mocked one where practical (see
  `tests/integration/e2e_test.rs` for the existing pattern).
- **Comments explain *why*, not *what*.** Code should be readable enough
  that a comment restating it is redundant. Comments earn their place by
  explaining a non-obvious constraint, a security property, or a
  deliberate trade-off — see the existing codebase for the tone to match.
- **Don't touch working, tested code to add an unrelated feature if you
  can avoid it.** Several features in this codebase were deliberately
  built as new, additive modules specifically to avoid risking already-
  verified code — follow that pattern where it fits.
- **Update docs in the same PR**, not "in a follow-up" — a code change
  that makes `docs/THREAT_MODEL.md` or `docs/ROADMAP.md` inaccurate
  should update them as part of the same change.

## Cryptography changes specifically

Changes to `veil-core::crypto`, `veil-relay::forwarding`, or anything
touching key derivation, encryption, or the wire protocol get extra
scrutiny:

- Explain the security property you're changing, preserving, or adding,
  in the PR description — not just what the code does mechanically.
- If you're closing a gap listed in `docs/THREAT_MODEL.md`, say which one
  and how the tests prove it's actually closed (not just that the code
  compiles and existing tests still pass).
- If you're unsure whether a cryptographic design choice is sound, say
  so explicitly in the PR rather than presenting it with more confidence
  than you have. An honest "I think this is right but haven't verified
  X" is far more useful than confident code that's subtly wrong.

## Reporting bugs

Use [GitHub Issues](../../issues) for ordinary bugs. For security
vulnerabilities, see [`SECURITY.md`](SECURITY.md) instead — don't open a
public issue for those.

## Code of conduct

Be respectful, be patient with newcomers, and keep disagreements about
the code, not the person. That's the whole policy.
