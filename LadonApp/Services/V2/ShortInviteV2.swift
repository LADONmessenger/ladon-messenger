//
//  ShortInviteV2.swift
//  Ladon — short invite links (P8-UX-IOS-50).
//
//  A pairing code (PairingCodeV4) is 6,638 B of random-looking keys and
//  signatures, 8,859 characters as text — too long for a link in many
//  messengers. The short link carries a ticket instead; the code itself waits,
//  encrypted, on the blob relay for at most 24 hours.
//
//    https://ladon.app/i#ladoni1-<base64url(ticket)>          (235 characters)
//    ticket: [ver 0x01][host 1][digest 32][readCap 121]              (155 B)
//    digest  = SHA-256("ladon-invite-v1/code" ‖ code payload)
//    key     = HKDF-SHA256(digest, info "ladon-invite-v1/key")
//    readCap = the relay's capability token; its first 16 bytes are the blob id
//
//  What the ticket pins. The digest is both the secret and the commitment: the
//  opener recomputes it over what it decrypted, so neither the relay nor a
//  reader of the link (whose read cap also carries the delete right, and who
//  could therefore put another blob under the same id) can swap the code for
//  one of their own. Deriving the key from the content is sound here because
//  every code contains fresh random keys (one-time prekey id, X25519 and
//  ML-KEM-768 public keys) — nobody can guess a payload and test it.
//
//  What the relay sees. One 16 KB-bucket blob, uploaded and fetched over Tor
//  on a circuit of its own, without any identity. It can read nothing, but it
//  can tell an invite from an attachment: attachments come as two blobs and
//  with another lifetime. So it can count invites and see when one was stored,
//  fetched and deleted — not whose it was. The `#…` part never reaches ladon.app.
//
//  Whoever reads the link can open the invite, exactly as with the long link.
//  New is that they can ask the relay whether it is still there, and so learn
//  when the contact was added, and that they can delete it. In return nothing
//  stays behind in the messenger's history: once the contact was added the
//  relay's copy is deleted, and after 24 hours it is gone in any case.
//
//  Fail-closed: no Tor, no link; anything that does not match is refused.
//

import Foundation
import CryptoKit

enum ShortInviteError: Error, Equatable {
    /// Tor did not become ready, or the relay could not be reached.
    case unreachable
    /// The relay no longer has the invite: expired, or already used.
    case gone
    /// What the relay returned is not the code the link names.
    case damaged

    var userMessage: String {
        switch self {
        case .unreachable: return LanguageManager.localized("No connection right now. Please try again.")
        case .gone:        return LanguageManager.localized("This invite link has expired or was already used. Ask for a new one.")
        case .damaged:     return LanguageManager.localized("This isn't a valid LADON messenger code.")
        }
    }
}

struct ShortInviteV2: Equatable {
    let host: BlobHost
    let digest: Data
    /// The relay's read capability, decoded (121 B, see blob-relay/src/capability.rs).
    let readCap: Data

    static let textPrefix = "ladoni1-"
    static let ticketLen = 2 + digestLen + readCapLen
    /// Prefix + unpadded base64url. The last character is always a letter or a
    /// digit, so no messenger cuts it off the link as punctuation.
    static let textLen = textPrefix.count + (ticketLen * 4 + 2) / 3

    private static let version: UInt8 = 0x01
    private static let digestLen = SHA256.byteCount
    private static let readCapLen = 121
    private static let bucket = AttachmentBucket.b16KB
    /// The attachment sealer puts a 32 B header before the padded content; the
    /// relay expects that size, and it keeps the frame like any other.
    private static let plaintextLen = 32 + bucket.byteSize

    private var blobID: Data { readCap.prefix(AttachmentDescriptor.blobIDByteCount) }

    // MARK: Text form

    var text: String {
        Self.textPrefix + PairingCodeV4.base64url(Data([Self.version, host.rawValue]) + digest + readCap)
    }

    /// The ticket inside a link, or inside pasted text around it.
    static func find(in text: String) -> ShortInviteV2? {
        guard let prefix = text.range(of: textPrefix) else { return nil }
        let encoded = String(text[prefix.upperBound...].prefix(textLen - textPrefix.count))
        guard let t = PairingCodeV4.fromBase64url(encoded), t.count == ticketLen, t[0] == version,
              let host = BlobHost.decode(wireByte: t[1]) else { return nil }
        return ShortInviteV2(host: host, digest: subdata(t, 2, digestLen), readCap: subdata(t, 2 + digestLen, readCapLen))
    }

    // MARK: Sealing

    private static func digest(of payload: Data) -> Data {
        Data(SHA256.hash(data: Data("ladon-invite-v1/code".utf8) + payload))
    }

    private static func key(from digest: Data) -> SymmetricKey {
        HKDF<SHA256>.deriveKey(inputKeyMaterial: SymmetricKey(data: digest),
                               info: Data("ladon-invite-v1/key".utf8), outputByteCount: 32)
    }

    static func seal(_ payload: Data, blobID: Data) throws -> (digest: Data, frame: Data) {
        guard payload.count == PairingCodeV4.payloadLen else { throw ShortInviteError.damaged }
        let digest = digest(of: payload)
        let padded = payload + Data(count: plaintextLen - payload.count)
        let frame = try AttachmentChunkCipher.seal(plaintext: padded, contentKeyBase: key(from: digest), blobID: blobID,
                                                   chunkIndex: 0, chunkCount: 1, bucket: bucket)
        return (digest, frame)
    }

    /// The code payload inside `frame`, only if it is the one this ticket names.
    func unseal(_ frame: Data) throws -> Data {
        guard let padded = try? AttachmentChunkCipher.open(frame: frame, contentKeyBase: Self.key(from: digest), blobID: blobID,
                                                           chunkIndex: 0, chunkCount: 1, bucket: Self.bucket),
              padded.count == Self.plaintextLen else { throw ShortInviteError.damaged }
        let payload = Data(padded.prefix(PairingCodeV4.payloadLen))
        guard Self.digest(of: payload).constantTimeEqual(digest) else { throw ShortInviteError.damaged }
        return payload
    }

    // MARK: Relay

    /// Below the relay's 24 h ceiling, so a small clock difference cannot trip it.
    private static let ttlSeconds: UInt64 = 24 * 3600 - 300
    private static let maxAttempts = 3
    /// A circuit that has not moved 16 KB by then is stalled; the next attempt gets a fresh one.
    private static let attemptTimeout: TimeInterval = 45
    private static let torTimeout: TimeInterval = 60

    /// Store `payload` on the relay and return the ticket for it.
    static func publish(_ payload: Data) async throws -> ShortInviteV2 {
        try await retrying {
            // A new blob id per attempt: an attempt whose answer got lost may
            // still have created its blob, and the relay refuses the id twice.
            let blobID = randomBytes(AttachmentDescriptor.blobIDByteCount)
            let host = BlobHost.selectFor(blobID: blobID)
            let (digest, frame) = try seal(payload, blobID: blobID)
            let receipt = try await AttachmentUploader.uploadBlob(
                blobID: blobID, frames: [frame], chunkCount: 1, bucket: bucket,
                digest: AttachmentMerkle.root(of: [frame]), host: host, ttlSeconds: ttlSeconds, progress: nil)
            guard let readCap = PairingCodeV4.fromBase64url(receipt.readCap),
                  readCap.count == readCapLen, readCap.prefix(blobID.count) == blobID else {
                throw ShortInviteError.damaged
            }
            return ShortInviteV2(host: host, digest: digest, readCap: readCap)
        }
    }

    /// Fetch and open the code payload this ticket names. The relay's copy
    /// stays until the contact was really added (`discardOpened`).
    func fetch() async throws -> Data {
        try await Self.retrying {
            let frames = try await AttachmentDownloader.fetchFrames(
                blobID: blobID, chunkCount: 1, readCap: PairingCodeV4.base64url(readCap), host: host, progress: nil)
            return try unseal(frames[0])
        }
    }

    private static func retrying<T: Sendable>(_ attempt: @escaping @Sendable () async throws -> T) async throws -> T {
        try await waitForTor()
        for n in 1...maxAttempts {
            do {
                return try await withThrowingTaskGroup(of: T.self) { group in
                    group.addTask { try await attempt() }
                    group.addTask {
                        try await Task.sleep(for: .seconds(attemptTimeout))
                        throw ShortInviteError.unreachable
                    }
                    defer { group.cancelAll() }
                    return try await group.next()!
                }
            } catch let error as ShortInviteError where error != .unreachable {
                throw error
            } catch {
                try Task.checkCancellation()
                if isGone(error) { throw ShortInviteError.gone }
                SecureLogger.torDiag("[INVITE] relay attempt \(n) of \(maxAttempts) failed")
            }
        }
        throw ShortInviteError.unreachable
    }

    /// 401: the capability has run out. 404/410: deleted or expired.
    private static func isGone(_ error: Error) -> Bool {
        guard case BlobRelayClient.BlobRelayError.httpStatus(let code, _) = error else { return false }
        return [401, 404, 410].contains(code)
    }

    /// A tapped link often cold-starts the app, before Tor has a circuit.
    private static func waitForTor() async throws {
        let deadline = Date().addingTimeInterval(torTimeout)
        while await !TorManager.shared.isTorReady {
            guard Date() < deadline else { throw ShortInviteError.unreachable }
            try await Task.sleep(for: .milliseconds(300))
        }
    }

    // MARK: Pairing codes

    /// Mint a fresh invite code, store it on the relay and return its ticket.
    static func issue() async throws -> ShortInviteV2 {
        // Before minting: with `maxOwn` codes open, a new one replaces the oldest.
        // An upload that fails after this still does.
        try await waitForTor()
        let code = try await Task.detached(priority: .userInitiated) { try PairingCodeV4.issue(.invite) }.value
        do {
            return try await publish(PairingCodeV4.payload(ofText: code))
        } catch {
            // The link was never shown, so nobody may use its prekey.
            try? PrekeyStoreV2.consumeOwn(id: PairingCodeV4.parse(code).prekey.id)
            throw error
        }
    }

    /// The pairing code (text form) behind this ticket. The caller validates it
    /// like any other code (V2ContactAdder).
    func open() async throws -> String {
        let payload = try await fetch()
        Self.remember(self)
        return PairingCodeV4.text(ofPayload: payload)
    }

    // MARK: Clean-up

    private static let openedLock = NSLock()
    /// Tickets opened since launch, by digest, until their contact is added.
    private static var opened: [Data: ShortInviteV2] = [:]

    private static func remember(_ invite: ShortInviteV2) {
        openedLock.lock(); defer { openedLock.unlock() }
        opened[invite.digest] = invite
    }

    /// The contact of `code` was added: delete the relay's copy, if the code
    /// came from a short link. Not earlier — deleting on opening would tell the
    /// sender that the link was looked at, and would leave nothing to retry
    /// with. Best effort: the relay drops it after 24 hours anyway.
    static func discardOpened(code: String) {
        guard let payload = try? PairingCodeV4.payload(ofText: code) else { return }
        openedLock.lock()
        let invite = opened.removeValue(forKey: digest(of: payload))
        openedLock.unlock()
        guard let invite else { return }
        Task.detached(priority: .utility) {
            try? await BlobRelayClient.forTransfer(host: invite.host)
                .deleteBlob(blobID: invite.blobID, deleteCap: PairingCodeV4.base64url(invite.readCap))
        }
    }
}
