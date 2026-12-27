import Crypto
import Foundation
import NIOCore
import NIOPosix
import NIOSSL
import NIOTLS
import SwanCore
import SwanStorage

private actor NIOAuthenticatedSMTPShutdownState {
    private var shutdownStarted = false
    private var shutdownTask: Task<Void, Error>?
    /// Identity of the exact in-flight shutdown task. Waiters can outlive a
    /// failed task and resume after a retry has been installed, so clearing
    /// by mere presence would let an old waiter erase the new generation.
    private var nextShutdownGeneration: UInt64 = 0
    private var shutdownTaskGeneration: UInt64?
    private var activeConnects = 0
    private var drainWaiters: [CheckedContinuation<Void, Never>] = []

    func beginConnect() throws {
        guard !shutdownStarted else { throw MailpitSMTPDeliveryError.shutDown }
        activeConnects += 1
    }

    func endConnect() {
        activeConnects -= 1
        guard activeConnects == 0 else { return }
        let waiters = drainWaiters
        drainWaiters.removeAll(keepingCapacity: false)
        for waiter in waiters { waiter.resume() }
    }

    func shutdown(group: MultiThreadedEventLoopGroup) async throws {
        if let shutdownTask {
            let awaitedGeneration = shutdownTaskGeneration
            do {
                try await shutdownTask.value
            } catch {
                if self.shutdownTaskGeneration == awaitedGeneration {
                    self.shutdownTask = nil
                    self.shutdownTaskGeneration = nil
                }
                throw error
            }
            return
        }
        shutdownStarted = true
        nextShutdownGeneration &+= 1
        let generation = nextShutdownGeneration
        let task = Task { [self] in
            await waitForConnectionsToDrain()
            try await group.shutdownGracefully()
        }
        shutdownTask = task
        shutdownTaskGeneration = generation
        do {
            try await task.value
        } catch {
            if self.shutdownTaskGeneration == generation {
                self.shutdownTask = nil
                self.shutdownTaskGeneration = nil
            }
            throw error
        }
    }

    private func waitForConnectionsToDrain() async {
        guard activeConnects > 0 else { return }
        await withCheckedContinuation { continuation in
            drainWaiters.append(continuation)
        }
    }
}

/// Production NIO transport for `AuthenticatedSMTPNetworkTransport`.
///
/// `NIOAuthenticatedSMTPTransport` owns the shared NIO event-loop group and
/// TLS context; `NIOAuthenticatedSMTPTLSConnection` is one SMTP session
/// (one channel) implementing the `SMTPTLSConnectionWithDeadline` seam.
/// Certificate hostname validation is performed by NIOSSL against the
/// configured expected hostname; the transport adapter independently checks
/// `authenticatedHostname` before permitting AUTH.
public struct NIOAuthenticatedSMTPTransport: Sendable {
    private let group: MultiThreadedEventLoopGroup
    private let tlsContext: NIOSSLContext
    private let shutdownState: NIOAuthenticatedSMTPShutdownState

    public init(group: MultiThreadedEventLoopGroup? = nil, additionalTrustRootsPEM: Data? = nil) throws {
        var tls = TLSConfiguration.makeClientConfiguration()
        tls.certificateVerification = .fullVerification
        if let pem = additionalTrustRootsPEM {
            tls.trustRoots = .certificates(try NIOSSLCertificate.fromPEMBytes([UInt8](pem)))
        }
        tlsContext = try NIOSSLContext(configuration: tls)
        let group = group ?? MultiThreadedEventLoopGroup(numberOfThreads: 2)
        self.group = group
        shutdownState = NIOAuthenticatedSMTPShutdownState()
    }

    /// The connect factory consumed by `AuthenticatedSMTPNetworkTransport`.
    /// The transport's own group is captured so the connection and the group
    /// cannot drift apart; the caller must not close the group separately.
    public func connect(
        configuration: AuthenticatedSMTPConfiguration,
        deadline: ContinuousClock.Instant
    ) async throws -> any SMTPTLSConnectionWithDeadline {
        try await shutdownState.beginConnect()
        do {
            let connection = try await NIOAuthenticatedSMTPTLSConnection.connect(
                configuration: configuration,
                group: group,
                tlsContext: tlsContext,
                deadline: deadline
            )
            await shutdownState.endConnect()
            return connection
        } catch {
            await shutdownState.endConnect()
            throw error
        }
    }

    public func makeTransport() -> AuthenticatedSMTPNetworkTransport {
        AuthenticatedSMTPNetworkTransport { configuration, deadline in
            try await self.connect(configuration: configuration, deadline: deadline)
        } shutdown: {
            try await self.shutdown()
        }
    }

    /// Shuts down this transport's event-loop group exactly once. The
    /// idempotent actor gate is shared by every value copy and by the
    /// `AuthenticatedSMTPNetworkTransport` closure passed to the outbox.
    public func shutdown() async throws {
        try await shutdownState.shutdown(group: group)
    }
}

/// One deadline-bounded SMTP session. The channel is created and the SMTP
/// greeting/EHLO/(START)TLS handshake complete inside `connect`; after that
/// the session serves `authenticate` and `send` calls. A deadline is applied
/// per call: the channel is closed at the deadline, which is the transport
/// contract rather than a cooperative timeout.
public struct NIOAuthenticatedSMTPTLSConnection: SMTPTLSConnectionWithDeadline {
    private let channel: Channel
    private let handler: NIOAuthenticatedSMTPClientHandler
    public let authenticatedHostname: String

    private init(channel: Channel, handler: NIOAuthenticatedSMTPClientHandler, hostname: String) {
        self.channel = channel
        self.handler = handler
        authenticatedHostname = hostname
    }

    static func connect(
        configuration: AuthenticatedSMTPConfiguration,
        group: MultiThreadedEventLoopGroup,
        tlsContext: NIOSSLContext,
        deadline: ContinuousClock.Instant
    ) async throws -> NIOAuthenticatedSMTPTLSConnection {
        guard configuration.mode != .plaintextLab,
              let expected = configuration.expectedHostname,
              !expected.isEmpty,
              let senderUsername = configuration.username,
              Self.safeSenderUsername(senderUsername) else {
            throw MailpitSMTPDeliveryError.invalidConfiguration
        }
        let connectRemaining = try Self.remainingTimeAmount(until: deadline)
        let boundedConnectTimeout = TimeAmount.nanoseconds(
            min(connectRemaining.nanoseconds, TimeAmount.milliseconds(10_000).nanoseconds)
        )
        let handler = NIOAuthenticatedSMTPClientHandler(
            configuration: configuration,
            expectedHostname: expected,
            senderUsername: senderUsername,
            tlsContext: tlsContext
        )
        let bootstrap = ClientBootstrap(group: group)
            .connectTimeout(boundedConnectTimeout)
            .channelOption(
                ChannelOptions.socket(SocketOptionLevel(IPPROTO_TCP), TCP_NODELAY),
                value: 1
            )
            .channelInitializer { channel in
                do {
                    if configuration.mode == .implicitTLS {
                        let tlsHandler = try NIOSSLClientHandler(
                            context: tlsContext,
                            serverHostname: expected
                        )
                        try channel.pipeline.syncOperations.addHandler(tlsHandler)
                    }
                    try channel.pipeline.syncOperations.addHandler(handler)
                    return channel.eventLoop.makeSucceededFuture(())
                } catch {
                    return channel.eventLoop.makeFailedFuture(error)
                }
            }
        let channel = try await Self.connectWithDeadline(
            bootstrap: bootstrap,
            host: configuration.host,
            port: configuration.port,
            timeout: connectRemaining
        )
        let authenticatedHostname: String
        do {
            authenticatedHostname = try await Self.awaitOnChannel(
                channel: channel,
                handler: handler,
                deadline: deadline
            ) {
                handler.readyFuture
            }
        } catch {
            try? await channel.close().get()
            throw error
        }
        return NIOAuthenticatedSMTPTLSConnection(
            channel: channel,
            handler: handler,
            hostname: authenticatedHostname
        )
    }

    public func authenticate(
        username: String,
        password: String,
        mechanism: SMTPAuthMechanism
    ) async throws {
        try await authenticate(
            username: username,
            password: password,
            mechanism: mechanism,
            deadline: .now.advanced(by: .seconds(30))
        )
    }

    public func authenticate(
        username: String,
        password: String,
        mechanism: SMTPAuthMechanism,
        deadline: ContinuousClock.Instant
    ) async throws {
        try await Self.awaitOnChannel(
            channel: channel,
            handler: handler,
            deadline: deadline
        ) {
            handler.enqueue(.authenticate(username: username, password: password, mechanism: mechanism))
        }
    }

    public func send(
        to: AccountEmailAddress,
        subject: String,
        body: String,
        idempotencyKey: String
    ) async throws {
        try await send(to: to, subject: subject, body: body, idempotencyKey: idempotencyKey, deadline: .now.advanced(by: .seconds(30)))
    }

    public func send(
        to: AccountEmailAddress,
        subject: String,
        body: String,
        idempotencyKey: String,
        deadline: ContinuousClock.Instant
    ) async throws {
        guard Self.safeHeader(subject), Self.safeBody(body) else {
            throw MailpitSMTPDeliveryError.invalidMessage
        }
        try await Self.awaitOnChannel(
            channel: channel,
            handler: handler,
            deadline: deadline
        ) {
            handler.enqueue(.send(to: to.value, subject: subject, dotStuffedBody: Self.dotStuff(body)))
        }
    }

    private static func remainingTimeAmount(
        until deadline: ContinuousClock.Instant
    ) throws -> TimeAmount {
        let now = ContinuousClock.now
        guard deadline > now else {
            throw MailpitSMTPDeliveryError.timedOut
        }
        let duration = now.duration(to: deadline)
        let seconds = duration.components.seconds
        let attoseconds = duration.components.attoseconds
        guard seconds >= 0, attoseconds >= 0 else {
            throw MailpitSMTPDeliveryError.timedOut
        }
        let (secNanos, secOverflow) = seconds.multipliedReportingOverflow(by: 1_000_000_000)
        let subNanos = attoseconds / 1_000_000_000
        let (totalNanos, addOverflow) = secNanos.addingReportingOverflow(subNanos)
        if secOverflow || addOverflow {
            return .nanoseconds(Int64.max)
        }
        guard totalNanos > 0 else {
            throw MailpitSMTPDeliveryError.timedOut
        }
        return .nanoseconds(totalNanos)
    }

    private static func connectWithDeadline(
        bootstrap: ClientBootstrap,
        host: String,
        port: Int,
        timeout: TimeAmount
    ) async throws -> Channel {
        let connectFuture = bootstrap.connect(host: host, port: port)
        let eventLoop = connectFuture.eventLoop
        let promise = eventLoop.makePromise(of: Channel.self)
        let state = ConnectTimeoutState()

        let timeoutTask = eventLoop.scheduleTask(in: timeout) {
            if state.markResolved() {
                promise.fail(MailpitSMTPDeliveryError.timedOut)
            }
        }
        connectFuture.whenComplete { result in
            timeoutTask.cancel()
            switch result {
            case let .success(channel):
                if state.markResolved() {
                    promise.succeed(channel)
                } else {
                    channel.close(promise: nil)
                }
            case let .failure(error):
                if state.markResolved() {
                    if case ChannelError.connectTimeout = error {
                        promise.fail(MailpitSMTPDeliveryError.timedOut)
                    } else {
                        promise.fail(MailpitSMTPDeliveryError.unavailable)
                    }
                }
            }
        }
        defer { timeoutTask.cancel() }
        return try await withTaskCancellationHandler {
            try await promise.futureResult.get()
        } onCancel: {
            timeoutTask.cancel()
            if state.markResolved() {
                promise.fail(CancellationError())
            }
        }
    }

    private static func awaitOnChannel<T: Sendable>(
        channel: Channel,
        handler: NIOAuthenticatedSMTPClientHandler,
        deadline: ContinuousClock.Instant,
        operation: () -> EventLoopFuture<T>
    ) async throws -> T {
        let remaining: TimeAmount
        do {
            remaining = try remainingTimeAmount(until: deadline)
        } catch {
            handler.timeout()
            throw error
        }
        let future = operation()
        let timeoutTask = channel.eventLoop.scheduleTask(in: remaining) {
            handler.failOnEventLoop(.timedOut)
        }
        future.whenComplete { _ in
            timeoutTask.cancel()
        }
        defer { timeoutTask.cancel() }
        return try await withTaskCancellationHandler {
            try await future.get()
        } onCancel: {
            timeoutTask.cancel()
            channel.close(promise: nil)
        }
    }

    private static func safeSenderUsername(_ value: String) -> Bool {
        let bytes = Array(value.utf8)
        return !bytes.isEmpty
            && bytes.allSatisfy {
                (0x21 ... 0x7e).contains($0) && $0 != 0x3c && $0 != 0x3e
            }
    }

    private static func safeHeader(_ value: String) -> Bool {
        let bytes = Array(value.utf8)
        return !bytes.isEmpty && bytes.count <= 160
            && bytes.allSatisfy { (0x20 ... 0x7e).contains($0) }
    }

    private static func safeBody(_ value: String) -> Bool {
        let bytes = Array(value.utf8)
        guard !bytes.isEmpty, bytes.count <= 4_096,
              bytes.allSatisfy({
                  $0 == 0x09 || $0 == 0x0a || (0x20 ... 0x7e).contains($0)
              }) else { return false }
        return value.split(separator: "\n", omittingEmptySubsequences: false).allSatisfy { line in
            line.utf8.count <= (line.first == "." ? 997 : 998)
        }
    }

    private static func dotStuff(_ value: String) -> String {
        value.split(separator: "\n", omittingEmptySubsequences: false).map { line in
            line.first == "." ? ".\(line)" : String(line)
        }.joined(separator: "\r\n")
    }
}

private final class ConnectTimeoutState: @unchecked Sendable {
    private let lock = NSLock()
    private var resolved = false

    func markResolved() -> Bool {
        lock.lock()
        defer { lock.unlock() }
        guard !resolved else { return false }
        resolved = true
        return true
    }
}

private enum NIOAuthenticatedSMTPOperation: Sendable {
    case authenticate(username: String, password: String, mechanism: SMTPAuthMechanism)
    case send(to: String, subject: String, dotStuffedBody: String)
}

/// Reply-driven SMTP session handler. NIO invokes it exclusively on one
/// channel event loop; all parser state is confined to that loop and only
/// completion promises cross back to Swift concurrency.
private final class NIOAuthenticatedSMTPClientHandler:
    ChannelInboundHandler,
    @unchecked Sendable
{
    typealias InboundIn = ByteBuffer
    typealias OutboundOut = ByteBuffer

    private enum Phase {
        case greeting
        case ehlo
        case startTLS
        case tlsHandshake
        case ehloAfterTLS
        case auth
        case mail
        case recipient
        case data
        case acceptance
        case quit
        case finished
    }

    private enum AuthStep {
        case none
        case loginUsername
        case loginPassword
    }

    private static let maximumReplyLineBytes = 1_000
    private static let maximumReplyLines = 64
    private static let maximumReplyBytes = 32 * 1_024
    private static let maximumLinesPerReply = 32
    private static let maximumBytesPerReply = 8 * 1_024

    private let configuration: AuthenticatedSMTPConfiguration
    private let expectedHostname: String
    private let senderUsername: String
    private let tlsContext: NIOSSLContext
    private var readyPromise: EventLoopPromise<String>?
    private var readyFutureStorage: EventLoopFuture<String>?
    private var verifiedHostname: String?
    private var context: ChannelHandlerContext?

    private var phase = Phase.greeting
    private var authStep = AuthStep.none
    private var pending: (operation: NIOAuthenticatedSMTPOperation, promise: EventLoopPromise<Void>)?
    private var pendingQueue: [(operation: NIOAuthenticatedSMTPOperation, promise: EventLoopPromise<Void>)] = []
    private var inbound = ByteBuffer()
    private var totalReplyLines = 0
    private var totalReplyBytes = 0
    private var currentReplyLines = 0
    private var currentReplyBytes = 0
    private var multilineCode: Int?
    private var completed = false

    init(
        configuration: AuthenticatedSMTPConfiguration,
        expectedHostname: String,
        senderUsername: String,
        tlsContext: NIOSSLContext
    ) {
        self.configuration = configuration
        self.expectedHostname = expectedHostname
        self.senderUsername = senderUsername
        self.tlsContext = tlsContext
    }

    var readyFuture: EventLoopFuture<String> {
        // `connect` calls this only after the channel initializer ran, so
        // `handlerAdded` has already created the promise on the channel's
        // event loop.
        readyFutureStorage!
    }

    func handlerAdded(context: ChannelHandlerContext) {
        self.context = context
        let promise = context.eventLoop.makePromise(of: String.self)
        readyPromise = promise
        readyFutureStorage = promise.futureResult
    }

    func channelActive(context: ChannelHandlerContext) {
        context.fireChannelActive()
    }

    func userInboundEventTriggered(context: ChannelHandlerContext, event: Any) {
        if let tlsEvent = event as? TLSUserEvent,
           case .handshakeCompleted = tlsEvent {
            guard !completed else { return }
            verifiedHostname = expectedHostname.lowercased()
            if phase == .tlsHandshake {
                phase = .ehloAfterTLS
                send("EHLO swan\r\n", context: context)
            }
            return
        }
        context.fireUserInboundEventTriggered(event)
    }

    func channelRead(context: ChannelHandlerContext, data: NIOAny) {
        guard !completed else { return }
        guard phase != .tlsHandshake else {
            fail(.protocolViolation)
            return
        }
        var bytes = unwrapInboundIn(data)
        totalReplyBytes += bytes.readableBytes
        guard totalReplyBytes <= Self.maximumReplyBytes else {
            fail(.protocolViolation)
            return
        }
        inbound.writeBuffer(&bytes)
        parseLines(context)
    }

    func channelInactive(context _: ChannelHandlerContext) {
        if !completed {
            completed = true
            completeAll(.unavailable)
        }
    }

    func errorCaught(context _: ChannelHandlerContext, error _: any Error) {
        fail(.unavailable)
    }

    func timeout() {
        guard let context else { return }
        if context.eventLoop.inEventLoop {
            fail(.timedOut)
        } else {
            context.eventLoop.execute {
                self.fail(.timedOut)
            }
        }
    }

    func failOnEventLoop(_ error: MailpitSMTPDeliveryError) {
        fail(error)
    }

    func enqueue(_ operation: NIOAuthenticatedSMTPOperation) -> EventLoopFuture<Void> {
        let promise = context!.eventLoop.makePromise(of: Void.self)
        let future = promise.futureResult
        context!.eventLoop.execute {
            if self.completed {
                promise.fail(MailpitSMTPDeliveryError.unavailable)
                return
            }
            if self.pending == nil {
                self.pending = (operation, promise)
                self.beginPending()
            } else {
                self.pendingQueue.append((operation, promise))
            }
        }
        return future
    }

    private func beginPending() {
        guard let context, let pending else { return }
        switch pending.operation {
        case let .authenticate(username, password, mechanism):
            sendAuth(username: username, password: password, mechanism: mechanism, context: context)
        case let .send(to, subject, body):
            _ = (subject, body)
            phase = .mail
            send("MAIL FROM:<\(senderUsername)>\r\n", context: context)
            _ = to
        }
    }

    private func sendAuth(username: String, password: String, mechanism: SMTPAuthMechanism, context: ChannelHandlerContext) {
        switch mechanism {
        case .plain:
            let payload = "\0\(username)\0\(password)"
            let encoded = Data(payload.utf8).base64EncodedString()
            phase = .auth
            send("AUTH PLAIN \(encoded)\r\n", context: context)
        case .login:
            phase = .auth
            authStep = .loginUsername
            send("AUTH LOGIN\r\n", context: context)
        case .xoauth2:
            let payload = "user=\(username)\u{1}auth=Bearer \(password)\u{1}\u{1}"
            let encoded = Data(payload.utf8).base64EncodedString()
            phase = .auth
            send("AUTH XOAUTH2 \(encoded)\r\n", context: context)
        }
    }

    private func parseLines(_ context: ChannelHandlerContext) {
        while !completed,
              phase != .tlsHandshake,
              let lineFeed = inbound.readableBytesView.firstIndex(of: 0x0a) {
            let start = inbound.readerIndex
            guard lineFeed > start,
                  inbound.getInteger(at: lineFeed - 1, as: UInt8.self) == 0x0d else {
                fail(.protocolViolation)
                return
            }
            let lineLength = lineFeed - start - 1
            guard lineLength <= Self.maximumReplyLineBytes,
                  let line = inbound.readBytes(length: lineLength),
                  inbound.readInteger(as: UInt8.self) == 0x0d,
                  inbound.readInteger(as: UInt8.self) == 0x0a else {
                fail(.protocolViolation)
                return
            }
            processReplyLine(line, context: context)
        }
        guard completed || inbound.readableBytes <= Self.maximumReplyLineBytes + 2 else {
            fail(.protocolViolation)
            return
        }
        inbound.discardReadBytes()
    }

    private func processReplyLine(_ line: [UInt8], context: ChannelHandlerContext) {
        totalReplyLines += 1
        currentReplyLines += 1
        currentReplyBytes += line.count + 2
        guard totalReplyLines <= Self.maximumReplyLines,
              currentReplyLines <= Self.maximumLinesPerReply,
              currentReplyBytes <= Self.maximumBytesPerReply,
              line.count >= 4,
              line[0...2].allSatisfy({ (48 ... 57).contains($0) }),
              let code = Int(String(decoding: line[0...2], as: UTF8.self)),
              line[3] == 0x20 || line[3] == 0x2d else {
            fail(.protocolViolation)
            return
        }
        if let multilineCode {
            guard code == multilineCode else {
                fail(.protocolViolation)
                return
            }
            if line[3] == 0x20 {
                self.multilineCode = nil
                completeReply(code, context: context)
            }
        } else if line[3] == 0x2d {
            multilineCode = code
        } else {
            completeReply(code, context: context)
        }
    }

    private func completeReply(_ code: Int, context: ChannelHandlerContext) {
        currentReplyLines = 0
        currentReplyBytes = 0
        switch phase {
        case .greeting:
            guard code == 220 else {
                fail(.protocolViolation)
                return
            }
            phase = .ehlo
            send("EHLO swan\r\n", context: context)
        case .ehlo:
            guard code == 250 else {
                fail(.protocolViolation)
                return
            }
            if configuration.mode == .startTLS {
                phase = .startTLS
                send("STARTTLS\r\n", context: context)
            } else {
                guard let verifiedHostname else {
                    fail(.unavailable)
                    return
                }
                phase = .finished
                succeedReady(verifiedHostname)
            }
        case .startTLS:
            guard code == 220 else {
                fail(.protocolViolation)
                return
            }
            guard inbound.readableBytes == 0 else {
                fail(.protocolViolation)
                return
            }
            phase = .tlsHandshake
            do {
                let tlsHandler = try NIOSSLClientHandler(
                    context: tlsContext,
                    serverHostname: expectedHostname
                )
                try context.pipeline.syncOperations.addHandler(tlsHandler, position: .first)
            } catch {
                fail(.unavailable)
            }
        case .ehloAfterTLS:
            guard code == 250 else {
                fail(.protocolViolation)
                return
            }
            guard let verifiedHostname else {
                fail(.unavailable)
                return
            }
            phase = .finished
            succeedReady(verifiedHostname)
        case .tlsHandshake:
            // During the TLS handshake the NIOSSL handler consumes the
            // channel bytes; an SMTP reply here is a protocol violation.
            fail(.protocolViolation)
        case .auth:
            switch authStep {
            case .loginUsername:
                guard code == 334 else {
                    fail(.protocolViolation)
                    return
                }
                if case let .authenticate(username, _, _) = pending?.operation {
                    authStep = .loginPassword
                    send("\(Data(username.utf8).base64EncodedString())\r\n", context: context)
                } else {
                    fail(.protocolViolation)
                }
            case .loginPassword:
                guard code == 334 else {
                    fail(.protocolViolation)
                    return
                }
                if case let .authenticate(_, password, _) = pending?.operation {
                    authStep = .none
                    send("\(Data(password.utf8).base64EncodedString())\r\n", context: context)
                } else {
                    fail(.protocolViolation)
                }
            case .none:
                guard code == 235 else {
                    fail(.protocolViolation)
                    return
                }
                finishPending()
            }
        case .mail:
            guard code == 250 else {
                fail(.protocolViolation)
                return
            }
            if case .send = pending?.operation {
                phase = .recipient
                if case let .send(to, _, _) = pending?.operation {
                    send("RCPT TO:<\(to)>\r\n", context: context)
                }
            } else {
                fail(.protocolViolation)
            }
        case .recipient:
            guard code == 250 || code == 251 else {
                fail(.protocolViolation)
                return
            }
            phase = .data
            send("DATA\r\n", context: context)
        case .data:
            guard code == 354 else {
                fail(.protocolViolation)
                return
            }
            phase = .acceptance
            if case let .send(to, subject, body) = pending?.operation {
                let terminatedBody = body.hasSuffix("\r\n") ? body : "\(body)\r\n"
                let dataCommand = "From: <\(senderUsername)>\r\n"
                    + "To: <\(to)>\r\n"
                    + "Subject: \(subject)\r\n"
                    + "MIME-Version: 1.0\r\n"
                    + "Content-Type: text/plain; charset=us-ascii\r\n"
                    + "Content-Transfer-Encoding: 7bit\r\n"
                    + "\r\n"
                    + terminatedBody
                    + ".\r\n"
                send(dataCommand, context: context)
            } else {
                fail(.protocolViolation)
            }
        case .acceptance:
            guard code == 250 else {
                fail(.protocolViolation)
                return
            }
            phase = .quit
            send("QUIT\r\n", context: context)
        case .quit:
            guard code == 221 else {
                fail(.protocolViolation)
                return
            }
            phase = .finished
            finishPending()
        case .finished:
            fail(.protocolViolation)
        }
    }

    private func finishPending() {
        if let pending {
            let promise = pending.promise
            self.pending = nil
            promise.succeed(())
        }
        if !pendingQueue.isEmpty {
            let next = pendingQueue.removeFirst()
            pending = next
            beginPending()
        }
    }

    private func send(_ string: String, context: ChannelHandlerContext) {
        var buffer = context.channel.allocator.buffer(capacity: string.utf8.count)
        buffer.writeString(string)
        context.writeAndFlush(wrapOutboundOut(buffer)).whenFailure { [weak self] _ in
            self?.fail(.unavailable)
        }
    }

    private func fail(_ error: MailpitSMTPDeliveryError) {
        guard !completed else { return }
        completed = true
        completeAll(error)
    }

    private func succeedReady(_ hostname: String) {
        let promise = readyPromise
        readyPromise = nil
        promise?.succeed(hostname)
    }

    private func completeAll(_ error: MailpitSMTPDeliveryError) {
        if let pending {
            pending.promise.fail(error)
            self.pending = nil
        }
        for queued in pendingQueue {
            queued.promise.fail(error)
        }
        pendingQueue.removeAll()
        if let readyPromise {
            self.readyPromise = nil
            readyPromise.fail(error)
        }
        context?.close(promise: nil)
    }
}
