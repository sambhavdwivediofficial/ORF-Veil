# Changelog

All notable changes to this project are documented here. Format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/); versioning
follows [Semantic Versioning](https://semver.org/) once the project
reaches 1.0 — before that, `0.MINOR.0` marks a new feature, `0.x.PATCH`
marks a fix, per the convention noted in `docs/ROADMAP.md`.

## [Unreleased]

### Added
- HTTP-compatible health check endpoint for orchestration systems
  (Docker `HEALTHCHECK`, Kubernetes liveness/readiness probes) —
  `veil-relay::health`, wired into `docker/Dockerfile.relay` and
  published as an additional port per relay in `docker-compose.yml`
- `SECURITY.md` — private vulnerability disclosure policy and
  response-time commitments
- `CONTRIBUTING.md` — contributor guide, including extra review
  expectations for cryptography and wire-protocol changes
- `CHANGELOG.md` (this file)

## [0.2.0] — 2026

A major feature release: closes every gap tracked for v0.2 in
`docs/ROADMAP.md`, plus most of v0.3.

### Added
- **Receiving client.** `veil-sdk::receiver` polls relay mailboxes over
  the network and decrypts whatever is addressed to a given identity.
  A stateful `Receiver` reassembles multi-cell messages across repeated
  polls, even when fragments exit through different relays
  (`veil-core::Reassembler` wired in at the client layer)
- **Sender-identity envelope** (`veil-sdk::envelope`) carrying the
  sender's ephemeral public key alongside every delivered cell, so a
  genuinely separate recipient process can derive the decryption key
  from wire data alone — the receiving client above depends on this
- **Cover traffic.** `VeilClient::spawn_cover_traffic` sends dummy
  cells through freshly selected circuits at randomized intervals,
  cryptographically indistinguishable from real sends
- **Mailbox pull protocol** (`veil-relay::mailbox`,
  `veil-relay::pull_listener`) — the network-facing counterpart the
  receiving client talks to, running on each relay's main port + 1000
- **Topology discovery.** Relays answer a DESCRIBE request with their
  own id, public key, and address, so a client can build a `Topology`
  from nothing but a list of addresses instead of every public key
  being copied in by hand (`veil-routing::discovery`)
- **External topology loading** from a JSON file
  (`veil-routing::topology_file`), plus a full Docker Compose
  deployment — three relays with persistent identities and a
  dockerized client that resolves them via Docker's internal DNS
- **Subnet-diversity-aware path selection**
  (`select_diverse_path`) — a lightweight mitigation against a single
  operator running multiple relays on adjacent addresses, used by both
  real sends and cover traffic
- **Connection rate limiting.** `max_connections` is now enforced via a
  semaphore at accept time, with rejections tracked in relay metrics
- **Multi-cell message reassembly** on the receiving side, exercised
  end-to-end over real sockets in `tests/integration/e2e_test.rs`
- **Performance benchmark suite** (`crates/veil-core/benches`) covering
  fragmentation, per-cell encryption/decryption, key exchange, and the
  full fragment-and-encrypt send pipeline

### Changed
- `VeilClient::send` and cover traffic both now route through
  `select_diverse_path` instead of plain random selection

### Security
- Cell-count and timing correlation are now mitigated when cover
  traffic is explicitly enabled — see `docs/THREAT_MODEL.md`, which was
  updated to reflect that this protection is opt-in, not automatic

## [0.1.2] — 2026

### Added
- Persistent relay identity: `KeyPair::to_hex` / `KeyPair::from_hex`
  for serializing a relay's private key to config, and the
  `veil-relay-keygen` binary to generate one — without this, every
  relay restart produced a new cryptographic identity

## [0.1.1] — 2026

### Fixed
- Release workflow: added the permissions section required for
  artifact upload to succeed in GitHub Actions

## [0.1.0] — 2026

Initial release: the core fabric.

### Added
- Fixed-size cell format, fragmentation, and reassembly (`veil-core`)
- Per-cell ChaCha20-Poly1305 encryption, X25519 key exchange, and
  HKDF-SHA256 key derivation
- Relay node with TCP listener, onion-layer peeling, and
  connection-pooled forwarding (`veil-relay`)
- Random per-cell path selection and full nested-onion circuit
  construction (`veil-routing`)
- Client send path: fragment → encrypt → route → send (`veil-sdk`)
- Local demonstration harness (`veil-cli`)
- CI (build + test on Linux and Windows) and multi-platform release
  builds

[Unreleased]: https://github.com/sambhavdwivediofficial/ORF-Veil/compare/v0.2.0...HEAD
[0.2.0]: https://github.com/sambhavdwivediofficial/ORF-Veil/compare/v0.1.2...v0.2.0
[0.1.2]: https://github.com/sambhavdwivediofficial/ORF-Veil/compare/v0.1.1...v0.1.2
[0.1.1]: https://github.com/sambhavdwivediofficial/ORF-Veil/compare/v0.1.0...v0.1.1
[0.1.0]: https://github.com/sambhavdwivediofficial/ORF-Veil/releases/tag/v0.1.0
