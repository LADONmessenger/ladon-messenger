//
//  CallAudio.swift
//  Ladon — microphone and playback of a call.
//
//  Microphone → echo cancellation → Opus at a hard constant bitrate, and Opus →
//  earpiece or speaker with a small reserve against jitter. Sound exists only in
//  memory: nothing is recorded or written.
//

import AVFoundation

final class CallAudio: @unchecked Sendable {
    private static let packetFrames = 960             // 20 ms
    /// More than 80 ms waiting to be sent is thrown away.
    private static let maxWaiting = 4
    private let engine = AVAudioEngine()
    private let player = AVAudioPlayerNode()
    private var sink: AVAudioSinkNode?
    private let pcm = AVAudioFormat(standardFormatWithSampleRate: 48_000, channels: 1)!
    private let captureQueue = DispatchQueue(label: "app.ladon.call.capture", qos: .userInteractive)
    /// Everything that touches the engine, the player or the decoder runs here:
    /// frames arrive on the threads of two lines, reconfigurations on the main thread.
    private let engineQueue = DispatchQueue(label: "app.ladon.call.engine", qos: .userInteractive)
    private let lock = NSLock()
    private var encoder: AVAudioConverter?
    private var decoder: AVAudioConverter?
    private var resampler: AVAudioConverter?
    private var observers: [NSObjectProtocol] = []
    private var pending: [Float] = []
    private var outgoing: [Data] = []
    private var queued = 0
    private var lowest = Int.max
    private var sinceCheck = 0
    private var stopped = false             // engineQueue

    /// Before iOS switches the sound of a call on; it does that itself (CallKit).
    static func prepareSession() throws {
        let s = AVAudioSession.sharedInstance()
        try s.setCategory(.playAndRecord, mode: .voiceChat, options: [.allowBluetoothHFP])
        try s.setPreferredIOBufferDuration(0.010)
    }

    func start() throws { try engineQueue.sync { try startEngine() } }

    /// iOS gave the sound back, for instance after a phone call.
    func resume() { engineQueue.async { self.restart() } }

    private func startEngine() throws {
        var d = AudioStreamBasicDescription(mSampleRate: 48_000, mFormatID: kAudioFormatOpus, mFormatFlags: 0, mBytesPerPacket: 0,
                                            mFramesPerPacket: UInt32(Self.packetFrames), mBytesPerFrame: 0, mChannelsPerFrame: 1, mBitsPerChannel: 0, mReserved: 0)
        let opus = AVAudioFormat(streamDescription: &d)!
        encoder = AVAudioConverter(from: pcm, to: opus)
        encoder?.bitRate = CallV1.audioPacketLen * 8 * 50
        encoder?.bitRateStrategy = AVAudioBitRateStrategy_Constant
        decoder = AVAudioConverter(from: opus, to: pcm)
        try engine.inputNode.setVoiceProcessingEnabled(true)
        engine.attach(player)
        guard hasInput else { throw NoInput() }
        connect()
        // Echo cancellation and route changes make iOS reconfigure the audio, which stops the engine.
        observers = [
            NotificationCenter.default.addObserver(forName: .AVAudioEngineConfigurationChange, object: engine, queue: .main) { [weak self] _ in
                self?.engineQueue.async { self?.restart() }
            },
        ]
        try engine.start()
        player.play()
    }

    private struct NoInput: Error {}

    /// False for a moment while iOS takes the microphone away or switches it;
    /// connecting the engine then ends the app.
    private var hasInput: Bool {
        let f = engine.inputNode.outputFormat(forBus: 0)
        return f.sampleRate > 0 && f.channelCount > 0
    }

    private func connect() {
        engine.connect(player, to: engine.mainMixerNode, format: pcm)
        let f = engine.inputNode.outputFormat(forBus: 0)
        let mono = AVAudioFormat(standardFormatWithSampleRate: f.sampleRate, channels: 1)!
        resampler = f.sampleRate == pcm.sampleRate ? nil : AVAudioConverter(from: mono, to: pcm)
        // A sink delivers every 10 ms; a tap would only deliver every 100 ms.
        let s = AVAudioSinkNode { [weak self] _, count, list in
            guard let self, let data = list.pointee.mBuffers.mData else { return noErr }
            let samples = Array(UnsafeBufferPointer(start: data.assumingMemoryBound(to: Float.self), count: Int(count)))
            self.captureQueue.async { self.capture(samples, format: mono) }
            return noErr
        }
        engine.attach(s)
        engine.connect(engine.inputNode, to: s, format: f)
        sink = s
    }

    private func restart() {
        guard !stopped, !engine.isRunning, hasInput else { return }
        player.stop()
        lock.withLock { queued = 0 }
        engine.disconnectNodeOutput(player)
        if let sink {
            engine.disconnectNodeInput(sink)
            engine.detach(sink)
        }
        engine.disconnectNodeInput(engine.outputNode)
        engine.connect(engine.mainMixerNode, to: engine.outputNode, format: engine.outputNode.outputFormat(forBus: 0))
        connect()
        try? engine.start()
        if engine.isRunning { player.play() }
    }

    func stop() {
        observers.forEach(NotificationCenter.default.removeObserver)
        observers = []
        engineQueue.sync {
            stopped = true
            player.stop()
            engine.stop()
        }
        // Speech that was never sent. What the audio system itself still holds is out of reach.
        captureQueue.async { [self] in
            for i in pending.indices { pending[i] = 0 }
            pending = []
        }
        lock.withLock {
            for i in outgoing.indices { outgoing[i].securelyWipe() }
            outgoing = []
        }
    }

    func setSpeaker(_ on: Bool) {
        try? AVAudioSession.sharedInstance().overrideOutputAudioPort(on ? .speaker : .none)
    }

    /// The next 20 ms to send.
    func nextPacket() -> Data? {
        lock.withLock {
            outgoing.isEmpty ? nil : outgoing.removeFirst()
        }
    }

    // MARK: Microphone

    private func capture(_ samples: [Float], format: AVAudioFormat) {
        if let resampler {
            let input = buffer(samples, format: format)
            let output = AVAudioPCMBuffer(pcmFormat: pcm, frameCapacity: AVAudioFrameCount(Double(samples.count) * pcm.sampleRate / format.sampleRate) + 32)!
            resampler.convert(to: output, error: nil, withInputFrom: once(input))
            pending.append(contentsOf: UnsafeBufferPointer(start: output.floatChannelData![0], count: Int(output.frameLength)))
        } else {
            pending.append(contentsOf: samples)
        }
        while pending.count >= Self.packetFrames {
            encode(Array(pending.prefix(Self.packetFrames)))
            pending.removeFirst(Self.packetFrames)
        }
    }

    private func encode(_ samples: [Float]) {
        guard let encoder else { return }
        let c = AVAudioCompressedBuffer(format: encoder.outputFormat, packetCapacity: 1, maximumPacketSize: max(encoder.maximumOutputPacketSize, 1500))
        encoder.convert(to: c, error: nil, withInputFrom: once(buffer(samples, format: pcm)))
        // Only the constant size may leave (CallV1.audioPacketLen).
        guard c.packetCount == 1, Int(c.byteLength) == CallV1.audioPacketLen else { return }
        let packet = Data(bytes: c.data, count: Int(c.byteLength))
        lock.withLock {
            outgoing.append(packet)
            // Nobody takes packets before the call stands.
            if outgoing.count > Self.maxWaiting { outgoing.removeFirst() }
        }
    }

    // MARK: Playback

    /// Plays one packet with 120 ms of reserve. A reserve that stays needlessly high is reduced
    /// packet by packet, beyond 500 ms everything is dropped.
    func play(_ packet: Data) { engineQueue.async { self.playNow(packet) } }

    private func playNow(_ packet: Data) {
        guard !stopped, let decoder else { return }
        let waiting: Int? = lock.withLock {
            lowest = min(lowest, queued)
            sinceCheck += 1
            var skip = queued >= 25
            if sinceCheck >= 50 {
                skip = skip || lowest > 7
                (sinceCheck, lowest) = (0, .max)
            }
            return skip ? nil : queued
        }
        guard let waiting else { return }
        if waiting == 0 {
            schedule(buffer([Float](repeating: 0, count: 6 * Self.packetFrames), format: pcm))
        }
        let c = AVAudioCompressedBuffer(format: decoder.inputFormat, packetCapacity: 1, maximumPacketSize: packet.count)
        packet.withUnsafeBytes { c.data.copyMemory(from: $0.baseAddress!, byteCount: packet.count) }
        c.byteLength = UInt32(packet.count)
        c.packetCount = 1
        c.packetDescriptions![0] = AudioStreamPacketDescription(mStartOffset: 0, mVariableFramesInPacket: 0, mDataByteSize: UInt32(packet.count))
        let out = AVAudioPCMBuffer(pcmFormat: pcm, frameCapacity: AVAudioFrameCount(2 * Self.packetFrames))!
        decoder.convert(to: out, error: nil, withInputFrom: once(c))
        guard out.frameLength > 0 else { return }
        schedule(out)
    }

    private func schedule(_ b: AVAudioPCMBuffer) {
        lock.withLock { queued += 1 }
        player.scheduleBuffer(b) { [weak self] in
            guard let self else { return }
            self.lock.withLock { self.queued = max(0, self.queued - 1) }
        }
    }

    // MARK: Helpers

    private func buffer(_ samples: [Float], format: AVAudioFormat) -> AVAudioPCMBuffer {
        let b = AVAudioPCMBuffer(pcmFormat: format, frameCapacity: AVAudioFrameCount(samples.count))!
        b.frameLength = AVAudioFrameCount(samples.count)
        b.floatChannelData![0].update(from: samples, count: samples.count)
        return b
    }

    private func once(_ b: AVAudioBuffer) -> AVAudioConverterInputBlock {
        var given = false
        return { _, status in
            status.pointee = given ? .noDataNow : .haveData
            defer { given = true }
            return given ? nil : b
        }
    }
}
