# Changelog

All notable changes to this project are documented here. Format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/); versioning
follows [Semantic Versioning](https://semver.org/) once the project
reaches 1.0 — before that, `0.MINOR.0` marks a new feature, `0.x.PATCH`
marks a fix, per the convention noted in `docs/ROADMAP.md`.

## [Unreleased]

### Added
- Receiving client: `veil-sdk::receiver` polls relay mailboxes over the
  network and decrypts whatever is addressed to a given identity, with
  a stateful `Receiver` that reassembles multi-cell messages across
  repeated polls even when fragments exit through different relays
- Sender-identity envelope (`veil-sdk::envelope`) so a genuinely
  separate recipient process can derive the decryption key from the
  wire data alone
- Cover traffic: `VeilClient::spawn_cover_traffic` sends dummy cells
  through freshly selected circuits at randomized intervals
- Topology discovery: relays answer a DESCRIBE request with their own
  id, public key, and address, so a client can build a `Topology` from
  nothing but a list of addresses (`veil-routing::discovery`)
- External topology loading from a JSON file
  (`veil-routing::topology_file`), plus a full Docker Compose
  deployment with a dockerized client that resolves relays via Docker's
  internal DNS
- Subnet-diversity-aware path selection
  (`veil-routing::path_selection::select_diverse_path`), a lightweight
  mitigation against a single operator running multiple relays on
  adjacent addresses
- Connection rate limiting on relays (`max_connections` now enforced
  via a semaphore at accept time)
- HTTP-compatible health check endpoint for orchestration systems
  (Docker `HEALTHCHECK`, Kubernetes probes) — `veil-relay::health`
- Performance benchmark suite (`crates/veil-core/benches`) covering
  fragmentation, per-cell encryption/decryption, key exchange, and the
  full fragment-and-encrypt send pipeline

### Changed
- `VeilClient::send` and cover traffic now both use
  `select_diverse_path` instead of plain random selection

### Security
- Relay identity is now a persisted X25519 keypair
  (`static_secret_hex`, generated via `veil-relay-keygen`) instead of a
  fresh ephemeral one on every restart

## [0.1.2]

### Changed
- Persistent relay identity: `KeyPair::to_hex` / `KeyPair::from_hex` for
  serializing a relay's private key, plus the `veil-relay-keygen` binary
  to generate one

## [0.1.1]

### Fixed
- Release workflow: added the permissions section needed for artifact
  upload to succeed in GitHub Actions

## [0.1.0]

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

[Unreleased]: https://github.com/sambhavdwivediofficial/ORF-Veil/compare/v0.1.2...HEAD
[0.1.2]: https://github.com/sambhavdwivediofficial/ORF-Veil/compare/v0.1.1...v0.1.2
[0.1.1]: https://github.com/sambhavdwivediofficial/ORF-Veil/compare/v0.1.0...v0.1.1
[0.1.0]: https://github.com/sambhavdwivediofficial/ORF-Veil/releases/tag/v0.1.0
