//
//  CallSession.swift
//  Ladon — one call: its lines, its clock and its end.
//
//  The called phone dials the caller's one-time address and keeps two lines
//  up; every frame goes out on all of them and the first copy counts. After the
//  caller changed its network it dials as well: its own address takes long to
//  be reachable again, the called phone's address stayed up. From the
//  first line on, both sides send a frame every 40 ms, so ringing, answering,
//  speaking, silence and mute look the same from outside.
//

import CryptoKit
import Foundation

/// The caller's private key for one call. The one place it lives in, so it is
/// wiped as soon as nothing of the call needs it any more.
final class CallKey: @unchecked Sendable {
    fileprivate var pair: HKEMKeyPairV2
    init(_ pair: HKEMKeyPairV2) { self.pair = pair }
    var publicKey: Data { pair.publicKeyBytes() }
    deinit { _ = wipeSecretInPlace(&pair.kySk) }
}

final class CallSession: @unchecked Sendable {
    enum End: Equatable { case hungUp, declined, unanswered, lost, failed }
    enum Event: Equatable { case ringing, connected, lineLost, lineBack, ended(End) }

    /// Tor settings and services the session needs, so it does not reach into
    /// app-wide state from its threads.
    struct Transport: Sendable {
        let socksPort: @Sendable () -> UInt16?
        let forgetAddresses: @Sendable () -> Void
    }

    private enum Role { case caller(CallKey), called }

    let offer: CallOfferV1
    private let role: Role
    private let callerRid: Data
    private let calledRid: Data
    private let transport: Transport
    private let onEvent: @Sendable (Event) -> Void

    private static let wantedLines = 2
    private static let firstAttempts = 4
    private static let maxPending = 5
    /// Lines and attempts together, so a hostile contact cannot flood this phone.
    private static let maxOpen = 12
    /// One way in seconds. Above it people talk over each other; a line that
    /// carried less than was sent stays behind until it is replaced.
    private static let slowDelay = 0.7
    /// A frame comes every 40 ms. A line silent for this long no longer counts,
    /// so another one is opened beside it; it may still come back.
    private static let silence = 2.5
    /// Without any line for this long, an answered call is over.
    private static let lineLossLimit = 45.0

    private let lock = NSLock()
    private let clock = DispatchQueue(label: "app.ladon.call.clock", qos: .userInteractive)
    private var timer: DispatchSourceTimer?
    private var lines: [CallLine] = []
    private var opening: [CallLine] = []
    private var dialling = false
    /// Called: this phone's address, told to the caller. Caller: that address.
    private var calledAddress: String?
    /// Caller: its network changed during the call, so it keeps lines up too.
    private var moved = false
    private var lastWarmUp = 0.0
    private var attempts = 0
    private var firstAttempt = 0.0
    private var lastAttempt = 0.0
    private var handshakes = 0
    private var seenHellos: Set<Data> = []
    private var audio: CallAudio?
    private var muted = false
    private var answered = false        // called: the user accepted
    private var connected = false       // both sides may speak
    private var rang = false
    private var over = false
    private let started = CallLine.now
    private var withoutLineSince: Double?
    private var lastRefresh = 0.0
    private var sent: UInt32 = 0
    private var heard: UInt32 = 0
    private var lastHeard = 0.0
    private var echo: (sentAt: Double, arrived: Double) = (0, 0)
    private var delays: [Double] = []

    static func outgoing(offer: CallOfferV1, key: CallKey, ownRid: Data, peerRid: Data,
                         transport: Transport, onEvent: @escaping @Sendable (Event) -> Void) -> CallSession {
        CallSession(offer: offer, role: .caller(key), callerRid: ownRid, calledRid: peerRid, transport: transport, onEvent: onEvent)
    }

    /// `dialsAtOnce`: reach the caller while it still rings, which saves the
    /// wait after answering but shows the caller that this phone is online.
    /// Otherwise nothing leaves this phone before the user accepts.
    static func incoming(offer: CallOfferV1, ownRid: Data, peerRid: Data, dialsAtOnce: Bool,
                         transport: Transport, onEvent: @escaping @Sendable (Event) -> Void) -> CallSession {
        let s = CallSession(offer: offer, role: .called, callerRid: peerRid, calledRid: ownRid, transport: transport, onEvent: onEvent)
        s.lastWarmUp = CallLine.now
        if dialsAtOnce { s.dial() }
        return s
    }

    private init(offer: CallOfferV1, role: Role, callerRid: Data, calledRid: Data, transport: Transport,
                 onEvent: @escaping @Sendable (Event) -> Void) {
        (self.offer, self.role, self.callerRid, self.calledRid, self.transport, self.onEvent) = (offer, role, callerRid, calledRid, transport, onEvent)
        let t = DispatchSource.makeTimerSource(flags: .strict, queue: clock)
        t.schedule(deadline: .now(), repeating: CallV1.frameInterval, leeway: .milliseconds(1))
        t.setEventHandler { [weak self] in self?.tick() }
        timer = t
        t.resume()
    }

    /// nil if the system generator fails — then there is no call (fail closed).
    static func randomBytes(_ n: Int) -> Data? {
        var d = Data(count: n)
        let ok = d.withUnsafeMutableBytes { SecRandomCopyBytes(kSecRandomDefault, n, $0.baseAddress!) } == errSecSuccess
        return ok ? d : nil
    }

    // MARK: What the user does

    func answer() {
        lock.withLock { answered = true }
        dial()
    }

    /// Called side: where the caller can reach this phone during the call.
    func offerAddress(_ onion: String) { lock.withLock { calledAddress = onion } }

    /// This phone is on another network and its old connections are gone.
    func networkChanged() {
        lock.withLock {
            moved = true
            attempts = 0
        }
    }

    func setMuted(_ on: Bool) { lock.withLock { muted = on } }
    func attach(_ audio: CallAudio) { lock.withLock { self.audio = audio } }

    /// Tells the other side over the lines and ends the call. False if nothing
    /// arrives on them any more, so the other side has to be told another way.
    @discardableResult
    func hangUp() -> Bool {
        let told = sendLast(lock.withLock { connected || isCaller } ? .bye : .declined)
        finish(.hungUp, closeAfter: 0.5)
        return told
    }

    /// The other side ended the call with a chat message, before any line.
    func endedByPeer() { finish(isCaller ? .declined : .unanswered) }

    /// Leaves without a word; the caller hears it ring out.
    func abandon() { finish(.unanswered) }

    private var isCaller: Bool { if case .caller = role { true } else { false } }

    // MARK: Lines

    func dial() {
        guard lock.withLock({ defer { dialling = true }; return !dialling && !over }) else { return }
        Thread.detachNewThread { self.keepLinesUp() }
    }

    /// The side that dials. A line over Tor takes 2 to 15 s to come up (measured
    /// between two phones), so several start at once and none is given up early:
    /// while lines are missing, another one joins them; the first to arrive count.
    private func keepLinesUp() {
        while !isOver {
            refreshAddresses()
            if !isCaller { dropSlowest() }
            if attemptIsDue(), let onion = peerAddress, let port = transport.socksPort() {
                let line = CallLine()
                guard begin(line) else { return }
                Thread.detachNewThread { [self] in
                    if line.connect(onion: onion, socksPort: port, patience: 30) { open(line) }
                    finishLine(line)
                }
            }
            warmUp()
            Thread.sleep(forTimeInterval: 0.25)
        }
    }

    private var peerAddress: String? { isCaller ? lock.withLock { calledAddress } : offer.onion }

    /// The roles in the key exchange do not depend on who dialled.
    private func open(_ line: CallLine) {
        // The time limit of a line starts over with every byte, so on its own it
        // would let a silent stranger hold a place for the whole call.
        DispatchQueue.global().asyncAfter(deadline: .now() + 15) { [weak self, weak line] in
            guard let self, let line, !self.lock.withLock({ self.lines.contains { $0 === line } }) else { return }
            line.close()
        }
        if isCaller { openAsCaller(line) } else { openAsCalled(line) }
    }

    /// Tor has to look up an address before it can dial it, and forgets what it
    /// found every few minutes. Looked up while all is well, it is at hand when
    /// the network changes.
    private func warmUp() {
        let now = CallLine.now
        guard lock.withLock({
            guard connected, liveLines > 0, calledAddress != nil || !isCaller, now - lastWarmUp > 240 else { return false }
            lastWarmUp = now
            return true
        }), let onion = peerAddress, let port = transport.socksPort() else { return }
        Thread.detachNewThread { [self] in
            let line = CallLine()
            // A new address takes a few seconds to spread.
            if !line.connect(onion: onion, socksPort: port, patience: 30) { lock.withLock { lastWarmUp = now - 235 } }
            line.close()
        }
    }

    private func attemptIsDue() -> Bool {
        lock.withLock {
            guard !isCaller || moved && calledAddress != nil else { return false }
            let live = liveLines
            guard live < linesToHold else { return false }
            let pending = opening.filter { o in !lines.contains { $0 === o } }
            // Without any line there is no sound, so attempts follow each other faster.
            let pause = attempts < Self.firstAttempts ? 0 : live + pending.count < linesToHold ? 1 : live == 0 ? 2 : 5.0
            guard CallLine.now - lastAttempt >= pause else { return false }
            if pending.count >= Self.maxPending { pending[0].close() }
            lastAttempt = CallLine.now
            if attempts == 0 { firstAttempt = lastAttempt }
            attempts += 1
            return true
        }
    }

    /// Lines that carry something. Under `lock`.
    private var liveLines: Int { lines.filter { CallLine.now - $0.heardAt < Self.silence }.count }

    /// One more while the call lags, to replace its slowest line. Under `lock`.
    private var linesToHold: Int {
        let last = delays.suffix(25)
        return Self.wantedLines + (last.count == 25 && last.allSatisfy { $0 > Self.slowDelay } ? 1 : 0)
    }

    /// Called side: two seconds after a third line came up, the one that is
    /// furthest behind goes.
    private func dropSlowest() {
        lock.withLock {
            guard lines.count > Self.wantedLines, CallLine.now - (lines.last?.since ?? 0) > 2 else { return }
            lines.min { $0.newest < $1.newest }?.close()
            delays.removeAll()
        }
    }

    private func openAsCalled(_ line: CallLine) {
        guard lock.withLock({ liveLines < linesToHold }) else { return }
        do {
            var hybrid = try HKEMV2.encaps(publicKey: offer.hkemPk)
            var secret = hybrid.sharedKey
            hybrid = HKEMEncapsResult(sharedKey: Data(), ciphertext: hybrid.ciphertext)
            defer { secret.securelyWipe() }
            let hello = CallHelloKeysV1(hkemKey: secret, offer: offer, callerRid: callerRid, calledRid: calledRid, ciphertext: hybrid.ciphertext)
            guard line.write(CallHandshakeV1.hello(callId: offer.callId, ciphertext: hybrid.ciphertext, mac: hello.calledMac())) else { return }
            line.setTimeout(15)
            guard let raw = line.read(CallV1.frameLen) else { return }
            let answer = try CallHandshakeV1.parseAnswer(raw)
            let keys = hello.lineKeys(callerNonce: answer.nonce)
            guard keys.isCallerMac(answer.mac) else {
                return SecureLogger.torDiag("[CALL] line refused: no valid answer")
            }
            serve(line, sending: keys.calledToCaller, receiving: keys.callerToCalled)
        } catch {
            SecureLogger.error("[CALL] line could not be opened: \(error)")
        }
    }

    /// A connection reached this phone's one-time address. Blocks until it is gone.
    func accept(_ line: CallLine) {
        guard lock.withLock({ (isCaller || connected) && opening.count < Self.maxOpen }), begin(line) else { return line.close() }
        open(line)
        finishLine(line)
    }

    private func openAsCaller(_ line: CallLine) {
        guard case .caller(let key) = role else { return }
        line.setTimeout(15)
        guard let raw = line.read(CallV1.helloLen), let hello = try? CallHandshakeV1.parseHello(raw),
              hello.callId.constantTimeEqual(offer.callId) else {
            return SecureLogger.torDiag("[CALL] connection without this call's id refused")
        }
        // A key exchange costs time: never more than a few at once, and never
        // twice for the same hello.
        guard lock.withLock({
            guard handshakes < 4, seenHellos.insert(hello.mac).inserted else { return false }
            handshakes += 1
            return true
        }) else { return }
        var opened: CallHelloKeysV1?
        if var secret = try? HKEMV2.decaps(keyPair: key.pair, ciphertext: hello.ciphertext) {
            opened = CallHelloKeysV1(hkemKey: secret, offer: offer, callerRid: callerRid, calledRid: calledRid, ciphertext: hello.ciphertext)
            secret.securelyWipe()
        }
        lock.withLock { handshakes -= 1 }
        guard let opened, opened.isCalledMac(hello.mac) else {
            return SecureLogger.error("[CALL] hello failed authentication — refused")
        }
        guard lock.withLock({ liveLines < Self.wantedLines + 1 }), let nonce = Self.randomBytes(CallV1.nonceLen) else { return }
        let keys = opened.lineKeys(callerNonce: nonce)
        guard line.write(CallHandshakeV1.answer(nonce: nonce, mac: keys.callerMac())) else { return }
        serve(line, sending: keys.callerToCalled, receiving: keys.calledToCaller)
    }

    /// Carries frames until the line ends or a frame does not open.
    private func serve(_ line: CallLine, sending: SymmetricKey, receiving: SymmetricKey) {
        line.open(with: CallCipherV1(key: sending))
        var cipher = CallCipherV1(key: receiving)
        line.setTimeout(8)
        let (needed, back): (Bool, Bool) = lock.withLock {
            // Of attempts that arrive together the called side keeps two.
            guard !over, isCaller || liveLines < linesToHold else { return (false, false) }
            line.since = CallLine.now
            line.heardAt = line.since
            lines.append(line)
            defer { withoutLineSince = nil }
            return (true, withoutLineSince != nil && connected)
        }
        guard needed else { return }
        if back { onEvent(.lineBack) }
        SecureLogger.torDiag("[CALL] line up after \(String(format: "%.1f", CallLine.now - started)) s")
        while let raw = line.read(CallV1.frameLen) {
            guard let frame = try? cipher.open(raw) else {
                SecureLogger.error("[CALL] frame failed authentication — line closed")
                break
            }
            received(frame, on: line)
        }
        SecureLogger.torDiag("[CALL] line down")
    }

    private func begin(_ line: CallLine) -> Bool {
        lock.withLock {
            guard !over else { return false }
            opening.append(line)
            return true
        }
    }

    private func finishLine(_ line: CallLine) {
        line.close()
        let lost: Bool = lock.withLock {
            opening.removeAll { $0 === line }
            let had = !lines.isEmpty
            lines.removeAll { $0 === line }
            guard had, lines.isEmpty, !over else { return false }
            withoutLineSince = CallLine.now
            return connected
        }
        if lost { onEvent(.lineLost) }
    }

    /// Called side: what Tor remembers of the address goes stale when the caller
    /// changes networks. Forgetting it also ends attempts under way, so a call
    /// that never stood gets time first.
    private func refreshAddresses() {
        let due = lock.withLock {
            guard lines.isEmpty, attempts > 0, CallLine.now - lastRefresh > 20,
                  CallLine.now - (withoutLineSince ?? firstAttempt) > (withoutLineSince == nil ? 30 : 6) else { return false }
            lastRefresh = CallLine.now
            return true
        }
        if due { transport.forgetAddresses() }
    }

    // MARK: Clock

    /// The time this phone puts into its frames. Counted from the start of the
    /// call: the system's own clock counts from the last restart, and two
    /// contacts could tell by it that they talk to the same phone.
    private func callTime(_ now: Double) -> Double { now - started + 1 }

    private func tick() {
        let now = CallLine.now
        var end: End?
        let (frame, open): (CallFrameV1, [CallLine]) = lock.withLock {
            // Whoever accepts in the last second still gets the line.
            let patience = Double(CallV1.offerLifetimeSec) + (isCaller || answered ? 20 : 0)
            if !connected, now - started > patience {
                end = .unanswered
            } else if connected, let since = withoutLineSince, now - since > Self.lineLossLimit {
                end = .lost
            }
            sent &+= 1
            var frame = CallFrameV1(kind: isCaller || answered ? .voice : .ringing, number: sent, sentAt: callTime(now),
                                    echoOf: echo.sentAt, heldFor: echo.sentAt == 0 ? 0 : now - echo.arrived)
            if connected {
                if !isCaller { frame.address = calledAddress }
                // The microphone's packets are always taken, so nothing piles up while muted.
                let packets = (0..<CallV1.audioPacketsPerFrame).compactMap { _ in audio?.nextPacket() }
                if !muted { frame.audio = packets }
            }
            return (frame, lines)
        }
        if let end { return finish(end) }
        open.forEach { $0.send(frame) }
    }

    private func received(_ frame: CallFrameV1, on line: CallLine) {
        let now = CallLine.now
        var events: [Event] = [], end: End?, knowsAddress = false
        lock.withLock {
            line.newest = frame.sentAt
            line.heardAt = now
            guard frame.number > heard, !over else { return }
            heard = frame.number
            lastHeard = now
            echo = (frame.sentAt, now)
            // The other side writes these times: only plausible ones count.
            let delay = (callTime(now) - frame.echoOf - frame.heldFor) / 2
            if frame.echoOf > 0, frame.heldFor >= 0, (0...60).contains(delay) {
                delays.append(delay)
                if delays.count > 250 { delays.removeFirst() }
            }
            switch frame.kind {
            case .ringing:
                if isCaller, !rang { rang = true; events.append(.ringing) }
            case .voice:
                rang = true
                if !connected, isCaller || answered { connected = true; events.append(.connected) }
            case .declined: end = .declined
            case .bye: end = connected ? .hungUp : .unanswered
            }
            if isCaller, let address = frame.address, calledAddress == nil {
                calledAddress = address
                lastWarmUp = now - 235
                knowsAddress = true
            }
            // Queued under the lock, so frames of two lines keep their order.
            if connected { frame.audio.forEach { audio?.play($0) } }
        }
        events.forEach(onEvent)
        if let end { finish(end) }
        if knowsAddress { dial() }
    }

    var lineCount: Int { lock.withLock { lines.count } }

    /// When the other side was last heard on any line; nil before the first time.
    var lastSign: Double? { lock.withLock { lastHeard > 0 ? lastHeard : nil } }

    /// Median one-way delay of the last ten seconds, in milliseconds.
    var delay: Int? {
        let v = lock.withLock { delays }.sorted()
        return v.isEmpty ? nil : Int(v[v.count / 2] * 1000)
    }

    // MARK: End

    private var isOver: Bool { lock.withLock { over } }

    private func sendLast(_ kind: CallFrameV1.Kind) -> Bool {
        let (open, first): ([CallLine], UInt32) = lock.withLock { defer { sent &+= 1 }; return (over ? [] : lines, sent &+ 1) }
        let frame = CallFrameV1(kind: kind, number: first, sentAt: callTime(CallLine.now))
        open.forEach { $0.send(frame) }
        return !open.isEmpty && lock.withLock { liveLines > 0 }
    }

    private func finish(_ end: End, closeAfter delay: Double = 0) {
        guard lock.withLock({ if over { return false }; over = true; return true }) else { return }
        timer?.cancel()
        onEvent(.ended(end))
        DispatchQueue.global(qos: .userInitiated).asyncAfter(deadline: .now() + delay) { [self] in
            lock.withLock { lines + opening }.forEach { $0.close() }
        }
    }
}
