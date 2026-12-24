//
//  LaneSchedulerV2.swift
//  Ladon — the two constant-rate lanes of Addendum A2 §5.
//
//  While the session runs, each lane sends exactly one sealed request per
//  tick (T = 3 s, ±10 % uniform jitter that does not depend on content),
//  whatever the app is doing:
//
//    lane S (send connection):     real ENQUEUE > control ENQUEUE > DIR_GET > COVER
//    lane F (identity connection): DIR_PUT / PUSH_REGISTER > FETCH (rotating over the exits)
//
//  A real message waits for the next lane-S tick and takes the place of that
//  tick's cover; it is never sent in addition. Exchanges in a lane are
//  sequential: the next tick starts one interval after the previous one
//  started, or at once if the exchange took longer than that.
//
//  A call's offer does not wait: it brings lane S's next tick forward, and
//  the rate runs on from there. No extra request, but whoever sees the lane
//  can tell when a call is placed. Everything else keeps the tick.
//
//  Catch-up burst: on return to the foreground and on a push wake, lane F
//  runs exactly `SealedV2.catchUpBurst` fetch exchanges back to back.
//
//  Fail-closed: a job whose request cannot be built is not sent in any other
//  form; that tick carries the lane's default request (cover or fetch)
//  instead, so the rate stays constant. With no transport (Tor down) the
//  lanes send nothing and queued jobs time out.
//

import Foundation

enum LaneSchedulerV2Error: Error, CustomStringConvertible {
    /// The job waited longer than `LaneSchedulerV2.maxQueueWait` for a tick.
    case timedOut
    /// The connections went away while the request was being built.
    case noConnection

    var description: String {
        switch self {
        case .timedOut: return "lanes: no tick within \(Int(LaneSchedulerV2.maxQueueWait)) s"
        case .noConnection: return "lanes: no connection"
        }
    }
}

/// The request of a running exchange. One place for its response key, so that
/// wiping it after the exchange reaches the only copy.
private final class RunningRequestV2: @unchecked Sendable {
    var request: SealedRequestV2
    init(_ request: SealedRequestV2) { self.request = request }
}

/// One unit of lane work: exactly one sealed exchange in one tick.
struct LaneJobV2: Sendable {
    let kind: SealedKindV2
    /// Called at the tick. Throwing means this job is not sent.
    let build: @Sendable () async throws -> (request: SealedRequestV2, entryUrl: URL)
    /// Receives the opened response, or the error.
    let complete: @Sendable (Result<OpenedSealedResponseV2, Error>) async -> Void
}

/// Lane-S priorities (A2 §5), highest first.
enum LaneSendPriorityV2: Int, CaseIterable, Sendable {
    case call = 0
    case realMessage = 1
    case controlMessage = 2
    case directoryLookup = 3
}

actor LaneSchedulerV2 {

    /// How long a queued job may wait for its tick before it fails.
    static let maxQueueWait: TimeInterval = 90

    private struct Pending {
        let job: LaneJobV2
        let enqueuedAt: Date
    }

    private var sendQueues: [[Pending]] = Array(repeating: [], count: LaneSendPriorityV2.allCases.count)
    private var fetchQueue: [Pending] = []

    private var sendTransport: SealedTransportV2?
    private var fetchTransport: SealedTransportV2?
    /// Default work per tick when nothing is queued.
    private var coverSource: (@Sendable () async -> LaneJobV2?)?
    private var fetchSource: (@Sendable () async -> LaneJobV2?)?

    private var sendLoop: Task<Void, Never>?
    private var fetchLoop: Task<Void, Never>?
    /// The fetch lane's current wait between ticks; cancelled to start a burst.
    private var fetchSleep: Task<Void, Never>?
    /// The exchange now running in each lane; cancelled when its connection goes.
    private var running: [SealedLaneV2: (exchange: Task<OpenedSealedResponseV2, Error>, kind: SealedKindV2, began: Date)] = [:]
    /// The send lane's; cancelled to send a call's offer at once.
    private var sendSleep: Task<Void, Never>?

    private var burstRemaining = 0
    private var burstWaiters: [CheckedContinuation<Void, Never>] = []

    // MARK: - Configuration

    func setSources(cover: @escaping @Sendable () async -> LaneJobV2?,
                    fetch: @escaping @Sendable () async -> LaneJobV2?) {
        coverSource = cover
        fetchSource = fetch
    }

    /// Swap the connections (Tor change). nil pauses the lanes: no request
    /// goes out until transports are set again. An exchange still running on
    /// an old connection ends here. Left alone it held its lane until its
    /// timeout, and after a wake neither a call nor a message came through for
    /// up to 20 s (18 Pro, 22.12.2026).
    func setTransports(send: SealedTransportV2?, fetch: SealedTransportV2?) {
        sendTransport = send
        fetchTransport = fetch
        running.values.forEach { $0.exchange.cancel() }
        if send == nil || fetch == nil { finishBurst() }
        if callIsWaiting { sendSleep?.cancel() }
    }

    /// A fresh connection for one lane, instead of one that hangs. The old
    /// session is not invalidated: a request started on an invalidated session
    /// ends the app.
    func replaceTransport(of lane: SealedLaneV2, with fresh: SealedTransportV2) {
        if lane == .send { sendTransport = fresh } else { fetchTransport = fresh }
        running[lane]?.exchange.cancel()
    }

    func start() {
        if sendLoop == nil {
            sendLoop = Task { [weak self] in
                guard let self else { return }
                await self.runLoop(.send)
            }
        }
        if fetchLoop == nil {
            fetchLoop = Task { [weak self] in
                guard let self else { return }
                await self.runLoop(.fetch)
            }
        }
    }

    /// End both loops (a scheduler built for a one-off, e.g. a self-test).
    /// Jobs still queued time out.
    func stop() {
        sendLoop?.cancel()
        fetchLoop?.cancel()
        fetchSleep?.cancel()
        sendSleep?.cancel()
        running.values.forEach { $0.exchange.cancel() }
        sendLoop = nil
        fetchLoop = nil
        finishBurst()
    }

    // MARK: - Submitting work

    /// Queue a lane-S job.
    func submitSend(_ job: LaneJobV2, priority: LaneSendPriorityV2) {
        precondition(job.kind.lane == .send, "lane-S job of kind \(job.kind)")
        sendQueues[priority.rawValue].append(Pending(job: job, enqueuedAt: Date()))
        if callIsWaiting { sendSleep?.cancel() }
    }

    /// Queue a lane-F job (DIR_PUT, PUSH_REGISTER).
    func submitFetchLane(_ job: LaneJobV2) {
        precondition(job.kind.lane == .fetch, "lane-F job of kind \(job.kind)")
        fetchQueue.append(Pending(job: job, enqueuedAt: Date()))
    }

    /// How long `runBurst` waits for the lanes to have connections. A push
    /// wake un-parks Tor and the lanes get their new connections a few
    /// seconds later; before, the burst found none, returned at once and the
    /// app went back to sleep with the messages still waiting (12 Pro,
    /// 13.10.2026). iOS gives a push wake about 30 s.
    static let burstReadyWait: TimeInterval = 15

    /// Whether the exchange in lane F stands in the way of a call that rang at
    /// `push`. One from before is a leftover of a stalled connection; a newer
    /// one gets time, a slow network may need several seconds.
    func fetchHangs(forCallAt push: Date) -> Bool {
        guard let began = running[.fetch]?.began else { return false }
        return Date().timeIntervalSince(began) > (began < push ? 1.5 : 10)
    }

    /// Whether cover traffic that gets no answer would hold up a call's offer.
    /// A message on its way is left alone.
    var coverHangs: Bool {
        guard let r = running[.send], r.kind == .cover else { return false }
        return Date().timeIntervalSince(r.began) > 2
    }

    /// Run a catch-up burst on lane F and return when it is done. A burst
    /// already running is joined, not extended: the count is fixed (A2 §5).
    /// Waits up to `burstReadyWait` for the lanes to have connections.
    func runBurst() async {
        let deadline = Date().addingTimeInterval(Self.burstReadyWait)
        while fetchLoop == nil || sendTransport == nil || fetchTransport == nil {
            guard Date() < deadline, !Task.isCancelled else {
                SecureLogger.torDiag("[V2] burst: lanes had no connections within \(Int(Self.burstReadyWait))s — nothing fetched")
                return
            }
            try? await Task.sleep(for: .milliseconds(200))
        }
        if burstRemaining == 0 {
            burstRemaining = SealedV2.catchUpBurst
            fetchSleep?.cancel()
        }
        await withCheckedContinuation { burstWaiters.append($0) }
    }

    // MARK: - The loops

    private func runLoop(_ lane: SealedLaneV2) async {
        var lastStart = Date.distantPast
        while !Task.isCancelled {
            let atOnce = lane == .fetch ? burstRemaining > 0 : callIsWaiting
            if !atOnce {
                let interval = SealedV2.tickSec * Double.random(in: SealedV2.tickJitter)
                let wait = interval - Date().timeIntervalSince(lastStart)
                if wait > 0 {
                    let sleeper = Task<Void, Never> { try? await Task.sleep(for: .seconds(wait)) }
                    if lane == .fetch { fetchSleep = sleeper } else { sendSleep = sleeper }
                    await sleeper.value
                    if lane == .fetch { fetchSleep = nil } else { sendSleep = nil }
                }
            }
            guard !Task.isCancelled else { break }
            lastStart = Date()
            let burstTick = lane == .fetch && burstRemaining > 0
            if burstTick { burstRemaining -= 1 }
            await runTick(lane, burstTick: burstTick)
            if burstTick && burstRemaining == 0 { finishBurst() }
        }
    }

    /// False without a connection: the loop would spin on a job it cannot send.
    private var callIsWaiting: Bool {
        sendTransport != nil && !sendQueues[LaneSendPriorityV2.call.rawValue].isEmpty
    }

    private func finishBurst() {
        burstRemaining = 0
        let waiters = burstWaiters
        burstWaiters.removeAll()
        for w in waiters { w.resume() }
    }

    /// One tick of `lane`: exactly one exchange, or none while paused.
    private func runTick(_ lane: SealedLaneV2, burstTick: Bool) async {
        await expireStaleJobs()
        guard transport(of: lane) != nil else { return }

        let queued: LaneJobV2? = burstTick ? nil : dequeue(lane)
        let fallback: (@Sendable () async -> LaneJobV2?)? = lane == .send ? coverSource : fetchSource

        var job = queued
        var built: (request: SealedRequestV2, entryUrl: URL)?
        if let j = job {
            do { built = try await j.build() } catch {
                await j.complete(.failure(error))
                job = nil
            }
        }
        if built == nil {
            // Nothing queued, or the queued job could not be built: the
            // lane's default request keeps the rate.
            guard let make = fallback, let j = await make() else { return }
            do {
                built = try await j.build()
                job = j
            } catch {
                await j.complete(.failure(error))
                return
            }
        }
        guard let j = job, let entryUrl = built?.entryUrl, let current = built.map({ RunningRequestV2($0.request) }) else { return }
        built = nil
        defer { current.request.wipe() }
        // Asked for only now: building took time, and the connection from
        // before may be gone. No suspension until the exchange is registered,
        // so a swap always finds it.
        guard let transport = transport(of: lane) else {
            return await j.complete(.failure(LaneSchedulerV2Error.noConnection))
        }
        let exchange = Task { try await transport.exchange(current.request, entryUrl: entryUrl) }
        running[lane] = (exchange, j.kind, Date())
        let result = await exchange.result
        running[lane] = nil
        await j.complete(result)
    }

    private func transport(of lane: SealedLaneV2) -> SealedTransportV2? {
        lane == .send ? sendTransport : fetchTransport
    }

    private func dequeue(_ lane: SealedLaneV2) -> LaneJobV2? {
        switch lane {
        case .send:
            for p in LaneSendPriorityV2.allCases where !sendQueues[p.rawValue].isEmpty {
                return sendQueues[p.rawValue].removeFirst().job
            }
            return nil
        case .fetch:
            return fetchQueue.isEmpty ? nil : fetchQueue.removeFirst().job
        }
    }

    private func expireStaleJobs() async {
        let cutoff = Date().addingTimeInterval(-Self.maxQueueWait)
        var expired: [LaneJobV2] = []
        for i in sendQueues.indices {
            expired += sendQueues[i].filter { $0.enqueuedAt < cutoff }.map(\.job)
            sendQueues[i].removeAll { $0.enqueuedAt < cutoff }
        }
        expired += fetchQueue.filter { $0.enqueuedAt < cutoff }.map(\.job)
        fetchQueue.removeAll { $0.enqueuedAt < cutoff }
        for j in expired { await j.complete(.failure(LaneSchedulerV2Error.timedOut)) }
    }
}

extension LaneSchedulerV2 {
    /// Submit a lane-S job and wait for its response.
    func sendLaneExchange(kind: SealedKindV2, priority: LaneSendPriorityV2,
                          build: @escaping @Sendable () async throws -> (request: SealedRequestV2, entryUrl: URL))
        async throws -> OpenedSealedResponseV2
    {
        try await withCheckedThrowingContinuation { cont in
            submitSend(LaneJobV2(kind: kind, build: build, complete: { cont.resume(with: $0) }), priority: priority)
        }
    }

    /// Submit a lane-F job (DIR_PUT, PUSH_REGISTER) and wait for its response.
    func fetchLaneExchange(kind: SealedKindV2,
                           build: @escaping @Sendable () async throws -> (request: SealedRequestV2, entryUrl: URL))
        async throws -> OpenedSealedResponseV2
    {
        try await withCheckedThrowingContinuation { cont in
            submitFetchLane(LaneJobV2(kind: kind, build: build, complete: { cont.resume(with: $0) }))
        }
    }
}
