//
//  CallProtocolV1.swift
//  Ladon — wire format and keys of a direct voice call over Tor.
//
//  The offer travels as an end-to-end encrypted control message in the chat.
//  The called phone dials the caller's one-time onion address. Once the call
//  stands it gives the caller an address of its own inside its frames, so that
//  whichever phone changes its network can dial the other one. Whoever dials,
//  every line opens with its own hybrid key exchange in the same roles:
//
//    called → caller   hello   (1,200 B)  version ‖ call id ‖ HKEM ciphertext ‖ MAC ‖ zeros
//    caller → called   answer  (400 B)    fresh nonce ‖ MAC ‖ zeros
//    both ways         frames  (400 B)    ChaCha20-Poly1305(384 B), one every 40 ms
//
//  Keys = HKDF-SHA256(ikm = K_hkem ‖ offer secret, salt = transcript hash, info = label)
//    hello:         salt = SHA-256(tag ‖ identities ‖ offer ‖ ciphertext)
//    all the rest:  salt = SHA-256(hello salt ‖ caller's nonce)
//
//  K_hkem is the hybrid X25519 + ML-KEM-768 secret (HKEMV2). The offer secret
//  is known only to the holder of the chat's ratchet session, which binds the
//  line to the contact. Both sides add fresh randomness to every line (the
//  ciphertext and the nonce), so no two lines share a key and frame counters
//  start at zero without ever repeating under one key.
//

import Foundation
import CryptoKit

enum CallV1 {
    static let version: UInt8 = 1
    static let callIdLen = 16
    static let secretLen = 32
    static let hkemPkLen = 1_216
    static let hkemCtLen = 1_120
    static let onionLen = 56
    static let macLen = 32
    static let nonceLen = 32

    static let helloLen = 1_200
    static let frameLen = 400
    static let plainLen = frameLen - 16
    static let frameInterval = 0.040

    /// Opus at a hard constant 24 kbit/s: every 20 ms packet has this size,
    /// so nothing about the speech shows in the length.
    static let audioPacketLen = 60
    static let audioPacketsPerFrame = 2

    /// An offer rings for this long; older ones are refused.
    static let offerLifetimeSec: UInt64 = 60
    /// Tolerated clock difference for offers from the future.
    static let clockSkewSec: UInt64 = 30

    enum Failure: Error, Equatable {
        case malformed
        case authentication
        case counterExhausted
    }
}

// MARK: - Offer

struct CallOfferV1: Equatable {
    static let encodedLen = 1 + CallV1.callIdLen + CallV1.hkemPkLen + CallV1.secretLen + CallV1.onionLen + 8

    let callId: Data
    /// The caller's HKEM key made for this call only.
    let hkemPk: Data
    var secret: Data
    /// 56 characters, without ".onion".
    let onion: String
    /// Protocol time (ClockSyncV2), seconds.
    let expiresAt: UInt64

    func encoded() -> Data {
        var out = Data([CallV1.version])
        out.append(callId)
        out.append(hkemPk)
        out.append(secret)
        out.append(Data(onion.utf8))
        out.append(expiresAt.callBytes)
        return out
    }

    init(callId: Data, hkemPk: Data, secret: Data, onion: String, expiresAt: UInt64) {
        (self.callId, self.hkemPk, self.secret, self.onion, self.expiresAt) = (callId, hkemPk, secret, onion, expiresAt)
    }

    /// Exactly this version, this length and a v3 onion address — or nil.
    init?(encoded raw: Data) {
        let bytes = Data(raw)
        guard bytes.count == Self.encodedLen, bytes[0] == CallV1.version else { return nil }
        var at = 1
        func take(_ n: Int) -> Data { defer { at += n }; return bytes.subdata(in: at..<at + n) }
        callId = take(CallV1.callIdLen)
        hkemPk = take(CallV1.hkemPkLen)
        secret = take(CallV1.secretLen)
        guard let onion = String(data: take(CallV1.onionLen), encoding: .ascii), Self.isOnion(onion) else { return nil }
        self.onion = onion
        expiresAt = take(8).callUInt64
    }

    static func isOnion(_ s: String) -> Bool {
        s.utf8.count == CallV1.onionLen && s.last == "d"
            && s.utf8.allSatisfy { (0x61...0x7a).contains($0) || (0x32...0x37).contains($0) }
    }

    func isCurrent(at now: UInt64) -> Bool {
        expiresAt > now && expiresAt - now <= CallV1.offerLifetimeSec + CallV1.clockSkewSec
    }
}

// MARK: - Line keys

/// Key schedule of one line. The hello is authenticated with a key both sides
/// have before the caller answers; everything after it also depends on the
/// caller's fresh nonce, so a recorded hello never leads to the same keys twice.
struct CallHelloKeysV1 {
    private let input: SymmetricKey
    private let transcript: Data
    private let calledConfirm: SymmetricKey

    /// `callerRid` and `calledRid` are the 32-byte identities of the chat.
    init(hkemKey: Data, offer: CallOfferV1, callerRid: Data, calledRid: Data, ciphertext: Data) {
        var h = SHA256()
        h.update(data: Data("LADON-CALL-v1".utf8))
        h.update(data: callerRid)
        h.update(data: calledRid)
        h.update(data: offer.encoded())
        h.update(data: ciphertext)
        transcript = Data(h.finalize())
        var ikm = hkemKey + offer.secret
        defer { ikm.securelyWipe() }
        input = SymmetricKey(data: ikm)
        calledConfirm = Self.derive(input, transcript, "called confirm")
    }

    func calledMac() -> Data { Data(HMAC<SHA256>.authenticationCode(for: transcript, using: calledConfirm)) }

    /// CryptoKit compares in constant time.
    func isCalledMac(_ mac: Data) -> Bool {
        HMAC<SHA256>.isValidAuthenticationCode(mac, authenticating: transcript, using: calledConfirm)
    }

    func lineKeys(callerNonce: Data) -> CallLineKeysV1 {
        let full = Data(SHA256.hash(data: transcript + callerNonce))
        return CallLineKeysV1(callerToCalled: Self.derive(input, full, "caller to called"),
                              calledToCaller: Self.derive(input, full, "called to caller"),
                              callerConfirm: Self.derive(input, full, "caller confirm"), transcript: full)
    }

    private static func derive(_ input: SymmetricKey, _ salt: Data, _ label: String) -> SymmetricKey {
        HKDF<SHA256>.deriveKey(inputKeyMaterial: input, salt: salt, info: Data(("LADON-CALL-v1 " + label).utf8), outputByteCount: 32)
    }
}

struct CallLineKeysV1 {
    let callerToCalled: SymmetricKey
    let calledToCaller: SymmetricKey
    fileprivate let callerConfirm: SymmetricKey
    fileprivate let transcript: Data

    func callerMac() -> Data { Data(HMAC<SHA256>.authenticationCode(for: transcript, using: callerConfirm)) }

    func isCallerMac(_ mac: Data) -> Bool {
        HMAC<SHA256>.isValidAuthenticationCode(mac, authenticating: transcript, using: callerConfirm)
    }
}

// MARK: - Hello and answer

enum CallHandshakeV1 {
    static func hello(callId: Data, ciphertext: Data, mac: Data) -> Data {
        padded(Data([CallV1.version]) + callId + ciphertext + mac, to: CallV1.helloLen)
    }

    static func parseHello(_ raw: Data) throws -> (callId: Data, ciphertext: Data, mac: Data) {
        let b = Data(raw), id = 1 + CallV1.callIdLen, ct = id + CallV1.hkemCtLen, end = ct + CallV1.macLen
        guard b.count == CallV1.helloLen, b[0] == CallV1.version, b[end...].allSatisfy({ $0 == 0 }) else { throw CallV1.Failure.malformed }
        return (b.subdata(in: 1..<id), b.subdata(in: id..<ct), b.subdata(in: ct..<end))
    }

    static func answer(nonce: Data, mac: Data) -> Data { padded(nonce + mac, to: CallV1.frameLen) }

    static func parseAnswer(_ raw: Data) throws -> (nonce: Data, mac: Data) {
        let b = Data(raw), end = CallV1.nonceLen + CallV1.macLen
        guard b.count == CallV1.frameLen, b[end...].allSatisfy({ $0 == 0 }) else { throw CallV1.Failure.malformed }
        return (b.subdata(in: 0..<CallV1.nonceLen), b.subdata(in: CallV1.nonceLen..<end))
    }

    private static func padded(_ d: Data, to n: Int) -> Data { d + Data(count: n - d.count) }
}

// MARK: - Frames

/// One 40 ms step of a call. Always the same size: speech, pause, mute,
/// ringing and hanging up cannot be told apart from outside.
struct CallFrameV1: Equatable {
    enum Kind: UInt8 { case ringing = 1, voice = 2, declined = 3, bye = 4 }

    var kind: Kind
    /// Counts the sender's frames over all lines; the first copy of a number counts.
    var number: UInt32
    /// Sender's monotonic time; the other side returns it, which measures the delay.
    var sentAt: Double
    var echoOf: Double = 0
    var heldFor: Double = 0
    var audio: [Data] = []
    /// The called phone's one-time address, for the caller to dial.
    var address: String?

    private static let addressAt = 30 + CallV1.audioPacketsPerFrame * CallV1.audioPacketLen

    func encoded() -> Data {
        var out = Data(capacity: CallV1.plainLen)
        out.append(kind.rawValue)
        let packets = audio.filter { $0.count == CallV1.audioPacketLen }.prefix(CallV1.audioPacketsPerFrame)
        out.append(UInt8(packets.count))
        out.append(number.callBytes)
        for t in [sentAt, echoOf, heldFor] { out.append(t.bitPattern.callBytes) }
        for p in packets { out.append(p) }
        out.append(Data(count: Self.addressAt - out.count))
        if let address, CallOfferV1.isOnion(address) { out.append(Data(address.utf8)) }
        out.append(Data(count: CallV1.plainLen - out.count))
        return out
    }

    init(kind: Kind, number: UInt32, sentAt: Double, echoOf: Double = 0, heldFor: Double = 0, audio: [Data] = []) {
        (self.kind, self.number, self.sentAt, self.echoOf, self.heldFor, self.audio) = (kind, number, sentAt, echoOf, heldFor, audio)
    }

    init(encoded raw: Data) throws {
        let b = Data(raw)
        guard b.count == CallV1.plainLen, let kind = Kind(rawValue: b[0]), b[1] <= CallV1.audioPacketsPerFrame else { throw CallV1.Failure.malformed }
        self.kind = kind
        number = UInt32(truncatingIfNeeded: (Data(count: 4) + b.subdata(in: 2..<6)).callUInt64)
        func time(_ i: Int) throws -> Double {
            let t = Double(bitPattern: b.subdata(in: i..<i + 8).callUInt64)
            guard t.isFinite else { throw CallV1.Failure.malformed }
            return t
        }
        sentAt = try time(6)
        echoOf = try time(14)
        heldFor = try time(22)
        audio = (0..<Int(b[1])).map { b.subdata(in: 30 + $0 * CallV1.audioPacketLen..<30 + ($0 + 1) * CallV1.audioPacketLen) }
        let onion = b.subdata(in: Self.addressAt..<Self.addressAt + CallV1.onionLen)
        if onion.contains(where: { $0 != 0 }) {
            guard let s = String(data: onion, encoding: .ascii), CallOfferV1.isOnion(s) else { throw CallV1.Failure.malformed }
            address = s
        }
    }
}

/// Seals or opens the frames of one direction of one line. The line is an
/// ordered stream, so the counter is implicit: a repeated, dropped, reordered
/// or altered frame fails to open, and the line is closed.
struct CallCipherV1 {
    private let key: SymmetricKey
    private var counter: UInt64 = 0

    init(key: SymmetricKey) { self.key = key }

    private mutating func nextNonce() throws -> ChaChaPoly.Nonce {
        guard counter < 1 << 32 else { throw CallV1.Failure.counterExhausted }
        defer { counter += 1 }
        return try ChaChaPoly.Nonce(data: Data(count: 4) + counter.callBytes)
    }

    mutating func seal(_ frame: CallFrameV1) throws -> Data {
        var plain = frame.encoded()
        defer { plain.securelyWipe() }
        let box = try ChaChaPoly.seal(plain, using: key, nonce: nextNonce())
        return box.ciphertext + box.tag
    }

    mutating func open(_ raw: Data) throws -> CallFrameV1 {
        let b = Data(raw)
        guard b.count == CallV1.frameLen else { throw CallV1.Failure.malformed }
        let box = try ChaChaPoly.SealedBox(nonce: nextNonce(), ciphertext: b.prefix(CallV1.plainLen), tag: b.suffix(16))
        guard var plain = try? ChaChaPoly.open(box, using: key) else { throw CallV1.Failure.authentication }
        defer { plain.securelyWipe() }
        return try CallFrameV1(encoded: plain)
    }
}

// MARK: - Bytes

private extension FixedWidthInteger {
    var callBytes: Data { withUnsafeBytes(of: bigEndian) { Data($0) } }
}

private extension Data {
    /// Big-endian value of exactly eight bytes.
    var callUInt64: UInt64 { reduce(0) { $0 << 8 | UInt64($1) } }
}
