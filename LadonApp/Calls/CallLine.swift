//
//  CallLine.swift
//  Ladon — one Tor connection of a call, and the listener behind the caller's
//  one-time address.
//
//  Plain blocking sockets on their own threads: a voice line has to deliver a
//  small frame every 40 ms for the whole call, also in the background.
//

import Foundation

final class CallLine: @unchecked Sendable {
    private let writeQueue = DispatchQueue(label: "app.ladon.call.line", qos: .userInteractive)
    private let lock = NSLock()
    private var fd: Int32
    private var closed = false
    private var waiting = 0
    private var cipher: CallCipherV1?
    /// When it came up, and the sending time of its newest frame (the other
    /// phone's clock). Only the session touches these, under its own lock.
    var since = 0.0
    var newest = 0.0
    /// When the last frame arrived here.
    var heardAt = 0.0

    init() { fd = -1 }

    init(accepted: Int32) {
        fd = accepted
        configure()
    }

    static var now: Double { Double(clock_gettime_nsec_np(CLOCK_MONOTONIC_RAW)) / 1e9 }

    static func loopback(_ port: UInt16) -> sockaddr_in {
        var a = sockaddr_in()
        a.sin_family = sa_family_t(AF_INET)
        a.sin_port = port.bigEndian
        a.sin_addr.s_addr = inet_addr("127.0.0.1")
        return a
    }

    /// Blocking: through Tor to `onion`, on a circuit of its own (SOCKS
    /// credentials used once). There is no other way out of this class.
    func connect(onion: String, socksPort: UInt16, patience: Int) -> Bool {
        guard CallOfferV1.isOnion(onion) else { return false }
        let s = socket(AF_INET, SOCK_STREAM, 0)
        guard s >= 0, lock.withLock({ if closed { return false }; fd = s; return true }) else {
            if s >= 0 { Darwin.close(s) }
            return false
        }
        configure()
        setTimeout(patience)
        var addr = Self.loopback(socksPort)
        let ok = withUnsafePointer(to: &addr) {
            $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { Darwin.connect(s, $0, socklen_t(MemoryLayout<sockaddr_in>.size)) }
        }
        let user = Array(UUID().uuidString.utf8), host = Array((onion + ".onion").utf8)
        guard ok == 0,
              write(Data([5, 1, 2])), let a = read(2), a[1] == 2,
              write(Data([1, UInt8(user.count)] + user + [UInt8(user.count)] + user)), let b = read(2), b[1] == 0,
              write(Data([5, 1, 0, 3, UInt8(host.count)] + host + [0, 80])), let c = read(10), c[1] == 0 else {
            close()
            return false
        }
        return true
    }

    func setTimeout(_ seconds: Int) {
        var tv = timeval(tv_sec: seconds, tv_usec: 0)
        setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, socklen_t(MemoryLayout<timeval>.size))
    }

    private func configure() {
        var one: Int32 = 1
        setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &one, 4)
        setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &one, 4)
    }

    /// The handshake is done; frames may go out from now on.
    func open(with cipher: CallCipherV1) { lock.withLock { self.cipher = cipher } }

    /// Queues a frame. A stalled line skips frames before sealing them, so it
    /// neither falls behind for good nor loses its counter.
    func send(_ frame: CallFrameV1) {
        guard lock.withLock({ if waiting >= 10 || closed || cipher == nil { return false }; waiting += 1; return true }) else { return }
        writeQueue.async { [self] in
            let sealed = lock.withLock { waiting -= 1; return try? cipher?.seal(frame) }
            guard let sealed, write(sealed) else { return close() }
        }
    }

    /// Ends every read and write. The descriptor itself is released with the
    /// object, when no thread can use it any more — its number could otherwise
    /// already belong to another connection.
    func close() {
        lock.withLock {
            guard !closed else { return }
            closed = true
            cipher = nil
            if fd >= 0 { shutdown(fd, SHUT_RDWR) }
        }
    }

    deinit { if fd >= 0 { Darwin.close(fd) } }

    func write(_ data: Data) -> Bool {
        data.withUnsafeBytes { raw in
            var off = 0
            while off < raw.count {
                let n = Darwin.write(fd, raw.baseAddress! + off, raw.count - off)
                if n <= 0 { return false }
                off += n
            }
            return true
        }
    }

    func read(_ count: Int) -> Data? {
        var out = Data(count: count)
        let ok = out.withUnsafeMutableBytes { raw in
            var off = 0
            while off < count {
                let n = Darwin.read(fd, raw.baseAddress! + off, count - off)
                if n <= 0 { return false }
                off += n
            }
            return true
        }
        return ok ? out : nil
    }
}

/// Listens on a free local port; only Tor's one-time address leads there, and
/// every connection has to prove itself with the call's hello.
final class CallListener: @unchecked Sendable {
    let port: UInt16
    private let lock = NSLock()
    private var stopped = false
    private var busy = 0
    /// More at once than a call ever needs.
    private static let maxBusy = 16

    init?(handler: @escaping @Sendable (CallLine) -> Void) {
        let s = socket(AF_INET, SOCK_STREAM, 0)
        guard s >= 0 else { return nil }
        var addr = CallLine.loopback(0), size = socklen_t(MemoryLayout<sockaddr_in>.size)
        let ok = withUnsafeMutablePointer(to: &addr) {
            $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                bind(s, $0, size) == 0 && listen(s, 4) == 0 && getsockname(s, $0, &size) == 0
            }
        }
        guard ok else { Darwin.close(s); return nil }
        port = UInt16(bigEndian: addr.sin_port)
        // Only this thread uses the socket, and it closes it after `stop()`. It
        // polls, because shutdown() does not wake a waiting accept() here.
        Thread.detachNewThread { [self] in
            var p = pollfd(fd: s, events: Int16(POLLIN), revents: 0)
            while !lock.withLock({ stopped }) {
                guard poll(&p, 1, 300) > 0 else { continue }
                let c = accept(s, nil, nil)
                guard c >= 0 else { break }
                let line = CallLine(accepted: c)
                let hasRoom = lock.withLock {
                    guard busy < Self.maxBusy else { return false }
                    busy += 1
                    return true
                }
                guard hasRoom else { line.close(); continue }
                Thread.detachNewThread { [self] in
                    handler(line)
                    lock.withLock { busy -= 1 }
                }
            }
            Darwin.close(s)
        }
    }

    func stop() { lock.withLock { stopped = true } }
}
