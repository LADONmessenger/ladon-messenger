# LADON messenger

An end-to-end encrypted messenger for iPhone, together with the relay servers it
talks to. This repository contains the complete source of the iOS app and of the
five relay services.

## What is in this repository

| Path | What it is |
|---|---|
| `LadonApp/`, `LadonApp.xcodeproj` | The iOS app (Swift, SwiftUI) |
| `Packages/LadonArgon2` | Argon2id (reference C implementation) as a local Swift package |
| `relay-core-v2/` | Shared Rust library: wire format, cryptography, stores |
| `entry-relay-v2/` | Entry relay — takes in every sealed request; besides it the app reaches only the blob relay |
| `exit-relay-v2/` | Exit relay — mailboxes and the recipient directory |
| `push-relay/` | Push relay — sends the same fixed notification for every message, and an empty one for every call, through Apple (`push-relay/src/apns.rs:123`, `:128`) |
| `blob-relay/` | Blob relay — stores encrypted attachments and encrypted invitations for at most 24 hours |
| `formal/` | ProVerif and Tamarin models of the pairing bootstrap and the ratchet |

## How it works, in short

Every statement below points to the code that implements it.

- **Hybrid post-quantum keys.** Each identity has a hybrid signature key
  (Ed25519 + ML-DSA-65) and a hybrid key-encapsulation key (X25519 + ML-KEM-768)
  — `LadonApp/Crypto/V2/BundleV2.swift:8-9`, `LadonApp/Crypto/OQSWrapper.m:14`,
  `:23`, `relay-core-v2/src/hsig.rs:57`.
- **Ratchet with a fresh post-quantum exchange on every turn.** Each DH turn of
  the double ratchet also performs a fresh one-time ML-KEM-768 exchange (frame
  version `0x04`) — `LadonApp/Services/V2/RelayClientV2.swift:110`, `:330-332`.
- **Tor only.** The app sends traffic through its embedded Tor client. A release
  build refuses to create a network session without Tor — there is no clearnet
  fallback (`LadonApp/Services/V2/V2SessionManager.swift:681-690`; the direct
  connection exists only in debug builds).
  One exception: the subscription. StoreKit reaches Apple's App Store directly,
  not through Tor (`LadonApp/Services/SubscriptionManager.swift:93`, `:154`).
- **Fixed-size requests.** Requests travel in fixed-size sealed frames:
  16,384 bytes on the send lane and 8,192 bytes on the fetch lane
  (`LadonApp/Crypto/V2/SealedRequestV2.swift:89-101`); the relays use the same
  16,384-byte envelope size (`relay-core-v2/src/constants.rs:10`).
- **Voice calls without a call server.** A call runs from phone to phone over
  Tor, to a one-time onion address, with a fresh hybrid key (X25519 +
  ML-KEM-768) for every line. The relays carry only the encrypted offer —
  `LadonApp/Calls/CallProtocolV1.swift`, `LadonApp/Calls/CallLine.swift`. A
  network observer can recognise from the data pattern that a call is going on,
  and for how long.
- **Short invite links.** The signed pairing code waits encrypted on the blob
  relay; the link carries its key and its hash in the `#` fragment —
  `LadonApp/Services/V2/ShortInviteV2.swift`.
- **Pinned servers.** The app connects only to relay servers whose keys are
  compiled into it, one active and one offline reserve key per host
  (`LadonApp/Security/CertificatePinning.swift`,
  `LadonApp/Attachments/BlobRelayPinning.swift`).
- **Keys sealed with the Secure Enclave.** The identity, ratchet sessions,
  one-time prekeys, delivery keys and contacts are stored in the iOS Keychain
  only as ciphertext, sealed with a hybrid key held in Apple's Secure Enclave
  (P-256 + ML-KEM-768) — `LadonApp/Crypto/V2/SealedKeychainV2.swift`. A
  Keychain dump alone does not reveal them; code running on the unlocked
  device can still use the chip.
- **No phone number, no address book.** The identity is a key pair generated on
  the device (`LadonApp/Views/ContentView.swift:678`); no phone number or e-mail
  is asked for. The app does not use the `Contacts` framework, and
  `LadonApp/Info.plist` has no contacts usage description.

## Formal models

`formal/proverif/bootstrap.pv` models the pairing code and the one-time-prekey
session bootstrap, `formal/proverif/ratchet.pv` the hybrid ratchet (frame
`0x04`), and `formal/tamarin/onetime.spthy` the property that one pairing code
opens at most one session. Each directory has a `run.sh`. The models describe
their own scope and simplifications in their header comments. The pairing-code
model predates the signed pairing-code format now used by
`LadonApp/Services/V2/PairingCodeV4.swift`.

There has been no external security audit.

## Building

**iOS app** — Xcode with the iOS 27 SDK, deployment target iOS 26.0 (the Secure Enclave offers ML-KEM from iOS 26 on). Builds for
devices only: `LadonApp/Crypto/liboqs.a` has no simulator slice
(`SUPPORTED_PLATFORMS = iphoneos`). Before the first build, download and verify
`tor.xcframework` as described in `LadonApp/Frameworks/TOR_FRAMEWORK.lock`, and build
`IPtProxy.xcframework` as described in `LadonApp/Frameworks/IPTPROXY_FRAMEWORK.lock`.
Open `LadonApp.xcodeproj`, select the `Ladon` scheme and your own signing team.

**Relays** — Rust (edition 2021) and CMake (needed by the vendored liboqs in the
`oqs` crate). In each relay directory:

```bash
cargo build --release
cargo test
```

## License

GNU Affero General Public License v3.0 — see `LICENSE`, with an additional
permission for app store distribution in `APP-STORE-PERMISSION.md`. Third-party
components and their licenses are listed in `THIRD_PARTY_NOTICES.md`.

## Contributions

External code contributions are not accepted at the moment. Bug reports and
security reports are welcome: info@ladon.app
