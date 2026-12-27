import Foundation
import NIOCore
import NIOPosix
import NIOSSL
import NIOTLS
import XCTest
@testable import SwanAccounts
import SwanStorage

final class NIOAuthenticatedSMTPTransportTests: XCTestCase {
    func testStartTLSUpgradesPipelineHeadAndEncryptsPostTLSEHLOAuthAndSend() async throws {
        let server = try await LocalTLSSMTPServer.start(mode: .startTLS)
        defer { Task { await server.close() } }

        let transport = try makeTransport(trustTestCA: true)
        defer { Task { try? await transport.shutdown() } }

        let configuration = try makeConfiguration(
            port: server.port,
            mode: .startTLS,
            username: "sender@hummingbird.codes",
            expectedHostname: "hummingbird.codes"
        )
        let deadline = ContinuousClock.now.advanced(by: .seconds(10))
        let start = ContinuousClock.now

        let connection = try await transport.connect(
            configuration: configuration,
            deadline: deadline
        )
        XCTAssertEqual(connection.authenticatedHostname, "hummingbird.codes")

        try await connection.authenticate(
            username: "sender@hummingbird.codes",
            password: "secret-password",
            mechanism: .plain,
            deadline: deadline
        )
        try await connection.send(
            to: try AccountEmailAddress("reader@example.test"),
            subject: "Swan STARTTLS proof",
            body: "hello\n.dot-line\nworld",
            idempotencyKey: "key-starttls",
            deadline: deadline
        )

        let elapsed = start.duration(to: .now)
        XCTAssertLessThan(elapsed, .seconds(3))

        let transcript = server.transcript()
        XCTAssertEqual(transcript.plaintextCommands, [
            "EHLO swan",
            "STARTTLS",
        ])
        XCTAssertEqual(transcript.encryptedCommands.prefix(5), [
            "EHLO swan",
            "AUTH PLAIN AHNlbmRlckBodW1taW5nYmlyZC5jb2RlcwBzZWNyZXQtcGFzc3dvcmQ=",
            "MAIL FROM:<sender@hummingbird.codes>",
            "RCPT TO:<reader@example.test>",
            "DATA",
        ])
        XCTAssertEqual(transcript.encryptedCommands.last, "QUIT")
        XCTAssertTrue(transcript.dataLines.contains("From: <sender@hummingbird.codes>"))
        XCTAssertTrue(transcript.dataLines.contains("Subject: Swan STARTTLS proof"))
        XCTAssertTrue(transcript.dataLines.contains("..dot-line"))
    }

    func testImplicitTLSCompletesDeliveryWithoutResettingGreeting() async throws {
        let server = try await LocalTLSSMTPServer.start(mode: .implicitTLS)
        defer { Task { await server.close() } }

        let transport = try makeTransport(trustTestCA: true)
        defer { Task { try? await transport.shutdown() } }

        let configuration = try makeConfiguration(
            port: server.port,
            mode: .implicitTLS,
            username: "sender@hummingbird.codes",
            expectedHostname: "hummingbird.codes"
        )
        let networkTransport = transport.makeTransport()
        let start = ContinuousClock.now

        try await networkTransport.deliver(
            configuration: configuration,
            to: try AccountEmailAddress("reader@example.test"),
            subject: "Swan implicit TLS proof",
            body: "implicit tls body",
            idempotencyKey: "key-implicit-tls",
            deadline: .now.advanced(by: .seconds(10))
        )

        let elapsed = start.duration(to: .now)
        XCTAssertLessThan(elapsed, .seconds(3))

        let transcript = server.transcript()
        XCTAssertTrue(transcript.plaintextCommands.isEmpty)
        XCTAssertEqual(transcript.encryptedCommands, [
            "EHLO swan",
            "AUTH PLAIN AHNlbmRlckBodW1taW5nYmlyZC5jb2RlcwBzZWNyZXQtcGFzc3dvcmQ=",
            "MAIL FROM:<sender@hummingbird.codes>",
            "RCPT TO:<reader@example.test>",
            "DATA",
            "QUIT",
        ])
        XCTAssertTrue(transcript.dataLines.contains("From: <sender@hummingbird.codes>"))
        XCTAssertTrue(transcript.dataLines.contains("implicit tls body"))
    }

    func testStartTLSRejectsPipelinedPreTLSBytesAfter220() async throws {
        for behavior in [
            LocalTLSSMTPBehavior.injectLineAfterStartTLS220,
            LocalTLSSMTPBehavior.injectPartialBytesAfterStartTLS220,
        ] {
            let server = try await LocalTLSSMTPServer.start(
                mode: .startTLS,
                behavior: behavior
            )
            defer { Task { await server.close() } }

            let transport = try makeTransport(trustTestCA: true)
            defer { Task { try? await transport.shutdown() } }

            let configuration = try makeConfiguration(
                port: server.port,
                mode: .startTLS,
                username: "sender@hummingbird.codes",
                expectedHostname: "hummingbird.codes"
            )
            await assertDeliveryError(.protocolViolation) {
                _ = try await transport.connect(
                    configuration: configuration,
                    deadline: .now.advanced(by: .seconds(5))
                )
            }
        }
    }

    func testRejectsMismatchedHostnameInStartTLSAndImplicitTLS() async throws {
        for mode in [SMTPMode.startTLS, SMTPMode.implicitTLS] {
            let server = try await LocalTLSSMTPServer.start(mode: mode)
            defer { Task { await server.close() } }

            let transport = try makeTransport(trustTestCA: true)
            defer { Task { try? await transport.shutdown() } }

            let configuration = try makeConfiguration(
                port: server.port,
                mode: mode,
                username: "sender@hummingbird.codes",
                expectedHostname: "wrong.example"
            )
            await assertDeliveryError(.unavailable) {
                _ = try await transport.connect(
                    configuration: configuration,
                    deadline: .now.advanced(by: .seconds(5))
                )
            }
        }
    }

    func testRejectsUntrustedCertificateInStartTLSAndImplicitTLS() async throws {
        for mode in [SMTPMode.startTLS, SMTPMode.implicitTLS] {
            let server = try await LocalTLSSMTPServer.start(mode: mode)
            defer { Task { await server.close() } }

            let transport = try makeTransport(trustTestCA: false)
            defer { Task { try? await transport.shutdown() } }

            let configuration = try makeConfiguration(
                port: server.port,
                mode: mode,
                username: "sender@hummingbird.codes",
                expectedHostname: "hummingbird.codes"
            )
            await assertDeliveryError(.unavailable) {
                _ = try await transport.connect(
                    configuration: configuration,
                    deadline: .now.advanced(by: .seconds(5))
                )
            }
        }
    }

    func testRejectsExpiredDeadlineBeforeOpeningSocket() async throws {
        let transport = try makeTransport(trustTestCA: true)
        defer { Task { try? await transport.shutdown() } }

        let configuration = try makeConfiguration(
            port: 1,
            mode: .startTLS,
            username: "sender@hummingbird.codes",
            expectedHostname: "hummingbird.codes"
        )
        await assertDeliveryError(.timedOut) {
            _ = try await transport.connect(
                configuration: configuration,
                deadline: .now.advanced(by: .milliseconds(-10))
            )
        }
    }

    func testEnforcesTimeoutOnStalledStartTLSHandshake() async throws {
        let server = try await LocalTLSSMTPServer.start(
            mode: .startTLS,
            behavior: .stallDuringTLSHandshake
        )
        defer { Task { await server.close() } }

        let transport = try makeTransport(trustTestCA: true)
        defer { Task { try? await transport.shutdown() } }

        let configuration = try makeConfiguration(
            port: server.port,
            mode: .startTLS,
            username: "sender@hummingbird.codes",
            expectedHostname: "hummingbird.codes"
        )
        let start = ContinuousClock.now
        await assertDeliveryError(.timedOut) {
            _ = try await transport.connect(
                configuration: configuration,
                deadline: .now.advanced(by: .milliseconds(150))
            )
        }
        XCTAssertLessThan(start.duration(to: .now), .seconds(2))
    }

    func testEnforcesTimeoutOnStalledAuthenticateAndSend() async throws {
        do {
            let server = try await LocalTLSSMTPServer.start(
                mode: .startTLS,
                behavior: .stallOnAuth
            )
            defer { Task { await server.close() } }

            let transport = try makeTransport(trustTestCA: true)
            defer { Task { try? await transport.shutdown() } }

            let configuration = try makeConfiguration(
                port: server.port,
                mode: .startTLS,
                username: "sender@hummingbird.codes",
                expectedHostname: "hummingbird.codes"
            )
            let connection = try await transport.connect(
                configuration: configuration,
                deadline: .now.advanced(by: .seconds(5))
            )
            let start = ContinuousClock.now
            await assertDeliveryError(.timedOut) {
                try await connection.authenticate(
                    username: "sender@hummingbird.codes",
                    password: "secret-password",
                    mechanism: .plain,
                    deadline: .now.advanced(by: .milliseconds(150))
                )
            }
            XCTAssertLessThan(start.duration(to: .now), .seconds(2))
        }

        do {
            let server = try await LocalTLSSMTPServer.start(
                mode: .startTLS,
                behavior: .stallOnMailFrom
            )
            defer { Task { await server.close() } }

            let transport = try makeTransport(trustTestCA: true)
            defer { Task { try? await transport.shutdown() } }

            let configuration = try makeConfiguration(
                port: server.port,
                mode: .startTLS,
                username: "sender@hummingbird.codes",
                expectedHostname: "hummingbird.codes"
            )
            let connection = try await transport.connect(
                configuration: configuration,
                deadline: .now.advanced(by: .seconds(5))
            )
            try await connection.authenticate(
                username: "sender@hummingbird.codes",
                password: "secret-password",
                mechanism: .plain,
                deadline: .now.advanced(by: .seconds(5))
            )
            let start = ContinuousClock.now
            await assertDeliveryError(.timedOut) {
                try await connection.send(
                    to: try AccountEmailAddress("reader@example.test"),
                    subject: "Stalled send",
                    body: "body",
                    idempotencyKey: "key-stalled-send",
                    deadline: .now.advanced(by: .milliseconds(150))
                )
            }
            XCTAssertLessThan(start.duration(to: .now), .seconds(2))
        }
    }

    func testRejectsMalformedSenderUsernames() async throws {
        let transport = try makeTransport(trustTestCA: true)
        defer { Task { try? await transport.shutdown() } }

        let invalidUsernames = [
            "",
            "sender\r\nRCPT TO:<evil@example.test>",
            "sender\ninjected@hummingbird.codes",
            "sender\rinjected@hummingbird.codes",
            "sender>injected@hummingbird.codes",
            "<sender@hummingbird.codes>",
            "sender with-space@hummingbird.codes",
            "sender\t@hummingbird.codes",
            "sender\u{00}@hummingbird.codes",
            "sender\u{7f}@hummingbird.codes",
        ]

        for username in invalidUsernames {
            let configuration = try makeConfiguration(
                port: 1,
                mode: .startTLS,
                username: username,
                expectedHostname: "hummingbird.codes"
            )
            await assertDeliveryError(.invalidConfiguration) {
                _ = try await transport.connect(
                    configuration: configuration,
                    deadline: .now.advanced(by: .seconds(5))
                )
            }
        }
    }

    private func makeTransport(trustTestCA: Bool) throws -> NIOAuthenticatedSMTPTransport {
        try NIOAuthenticatedSMTPTransport(
            additionalTrustRootsPEM: trustTestCA ? Data(SMTPLocalTLSCertificate.authority.utf8) : nil
        )
    }

    private func makeConfiguration(
        port: Int,
        mode: SMTPMode,
        username: String,
        expectedHostname: String
    ) throws -> AuthenticatedSMTPConfiguration {
        try AuthenticatedSMTPConfiguration(
            host: "127.0.0.1",
            port: port,
            mode: mode,
            username: username,
            password: "secret-password",
            mechanism: .plain,
            expectedHostname: expectedHostname
        )
    }

    private func assertDeliveryError(
        _ expected: MailpitSMTPDeliveryError,
        file: StaticString = #filePath,
        line: UInt = #line,
        _ operation: () async throws -> Void
    ) async {
        do {
            try await operation()
            XCTFail("expected \(expected), but operation succeeded", file: file, line: line)
        } catch {
            XCTAssertEqual(
                error as? MailpitSMTPDeliveryError,
                expected,
                "unexpected error: \(error)",
                file: file,
                line: line
            )
        }
    }
}

private enum LocalTLSSMTPBehavior: Sendable {
    case normal
    case injectLineAfterStartTLS220
    case injectPartialBytesAfterStartTLS220
    case stallDuringTLSHandshake
    case stallOnAuth
    case stallOnMailFrom
}

private struct LocalTLSSMTPTranscript: Sendable {
    var plaintextCommands: [String] = []
    var encryptedCommands: [String] = []
    var dataLines: [String] = []
}

private final class LocalTLSSMTPTranscriptStore: @unchecked Sendable {
    private let lock = NSLock()
    private var storage = LocalTLSSMTPTranscript()

    func recordCommand(_ command: String, encrypted: Bool) {
        lock.lock()
        defer { lock.unlock() }
        if encrypted {
            storage.encryptedCommands.append(command)
        } else {
            storage.plaintextCommands.append(command)
        }
    }

    func recordDataLine(_ line: String) {
        lock.lock()
        defer { lock.unlock() }
        storage.dataLines.append(line)
    }

    func snapshot() -> LocalTLSSMTPTranscript {
        lock.lock()
        defer { lock.unlock() }
        return storage
    }
}

private final class LocalTLSSMTPServer: @unchecked Sendable {
    let port: Int
    private let group: MultiThreadedEventLoopGroup
    private let channel: Channel
    private let store: LocalTLSSMTPTranscriptStore

    private init(
        port: Int,
        group: MultiThreadedEventLoopGroup,
        channel: Channel,
        store: LocalTLSSMTPTranscriptStore
    ) {
        self.port = port
        self.group = group
        self.channel = channel
        self.store = store
    }

    static func start(
        mode: SMTPMode,
        behavior: LocalTLSSMTPBehavior = .normal
    ) async throws -> LocalTLSSMTPServer {
        let group = MultiThreadedEventLoopGroup(numberOfThreads: 1)
        do {
            let tlsContext = try NIOSSLContext(
                configuration: SMTPLocalTLSCertificate.serverConfiguration()
            )
            let store = LocalTLSSMTPTranscriptStore()
            let bootstrap = ServerBootstrap(group: group)
                .serverChannelOption(ChannelOptions.socketOption(.so_reuseaddr), value: 1)
                .childChannelInitializer { channel in
                    do {
                        if mode == .implicitTLS {
                            try channel.pipeline.syncOperations.addHandler(
                                NIOSSLServerHandler(context: tlsContext)
                            )
                        }
                        try channel.pipeline.syncOperations.addHandler(
                            LocalTLSSMTPServerHandler(
                                mode: mode,
                                behavior: behavior,
                                tlsContext: tlsContext,
                                store: store
                            )
                        )
                        return channel.eventLoop.makeSucceededFuture(())
                    } catch {
                        return channel.eventLoop.makeFailedFuture(error)
                    }
                }
            let channel = try await bootstrap.bind(host: "127.0.0.1", port: 0).get()
            let port = try XCTUnwrap(channel.localAddress?.port)
            return LocalTLSSMTPServer(
                port: port,
                group: group,
                channel: channel,
                store: store
            )
        } catch {
            try? await group.shutdownGracefully()
            throw error
        }
    }

    func transcript() -> LocalTLSSMTPTranscript {
        store.snapshot()
    }

    func close() async {
        try? await channel.close().get()
        try? await group.shutdownGracefully()
    }
}

private final class LocalTLSSMTPServerHandler: ChannelInboundHandler, @unchecked Sendable {
    typealias InboundIn = ByteBuffer
    typealias OutboundOut = ByteBuffer

    private let mode: SMTPMode
    private let behavior: LocalTLSSMTPBehavior
    private let tlsContext: NIOSSLContext
    private let store: LocalTLSSMTPTranscriptStore

    private var inbound = ByteBuffer()
    private var tlsActive = false
    private var inData = false
    private var stalledInTLSHandshake = false

    init(
        mode: SMTPMode,
        behavior: LocalTLSSMTPBehavior,
        tlsContext: NIOSSLContext,
        store: LocalTLSSMTPTranscriptStore
    ) {
        self.mode = mode
        self.behavior = behavior
        self.tlsContext = tlsContext
        self.store = store
    }

    func channelActive(context: ChannelHandlerContext) {
        if mode == .startTLS {
            send("220 hummingbird.codes ESMTP\r\n", context: context)
        }
    }

    func userInboundEventTriggered(context: ChannelHandlerContext, event: Any) {
        if let tlsEvent = event as? TLSUserEvent,
           case .handshakeCompleted = tlsEvent {
            tlsActive = true
            if mode == .implicitTLS {
                send("220 hummingbird.codes ESMTP\r\n", context: context)
            }
            return
        }
        context.fireUserInboundEventTriggered(event)
    }

    func channelRead(context: ChannelHandlerContext, data: NIOAny) {
        if stalledInTLSHandshake {
            return
        }
        var bytes = unwrapInboundIn(data)
        inbound.writeBuffer(&bytes)
        while let lf = inbound.readableBytesView.firstIndex(of: 0x0a) {
            let start = inbound.readerIndex
            let count = lf - start
            guard let raw = inbound.readString(length: count) else { break }
            _ = inbound.readInteger(as: UInt8.self)
            let line = raw.hasSuffix("\r") ? String(raw.dropLast()) : raw
            handleLine(line, context: context)
            if stalledInTLSHandshake {
                break
            }
        }
        inbound.discardReadBytes()
    }

    func errorCaught(context: ChannelHandlerContext, error _: Error) {
        context.close(promise: nil)
    }

    private func handleLine(_ line: String, context: ChannelHandlerContext) {
        if inData {
            if line == "." {
                inData = false
                send("250 2.0.0 Ok: queued\r\n", context: context)
            } else {
                store.recordDataLine(line)
            }
            return
        }

        store.recordCommand(line, encrypted: tlsActive)
        let upper = line.uppercased()
        if upper.hasPrefix("EHLO ") {
            if tlsActive {
                send("250-hummingbird.codes\r\n250 AUTH PLAIN LOGIN XOAUTH2\r\n", context: context)
            } else {
                send("250-hummingbird.codes\r\n250 STARTTLS\r\n", context: context)
            }
        } else if upper == "STARTTLS" {
            switch behavior {
            case .injectLineAfterStartTLS220:
                send("220 Ready to start TLS\r\n250 injected\r\n", context: context)
            case .injectPartialBytesAfterStartTLS220:
                send("220 Ready to start TLS\r\nX", context: context)
            case .stallDuringTLSHandshake:
                stalledInTLSHandshake = true
                send("220 Ready to start TLS\r\n", context: context)
            case .normal, .stallOnAuth, .stallOnMailFrom:
                send("220 Ready to start TLS\r\n", context: context)
                do {
                    try context.pipeline.syncOperations.addHandler(
                        NIOSSLServerHandler(context: tlsContext),
                        position: .first
                    )
                } catch {
                    context.close(promise: nil)
                }
            }
        } else if upper.hasPrefix("AUTH ") {
            if behavior == .stallOnAuth {
                return
            }
            send("235 2.7.0 Authentication successful\r\n", context: context)
        } else if upper.hasPrefix("MAIL FROM:") {
            if behavior == .stallOnMailFrom {
                return
            }
            send("250 2.1.0 Ok\r\n", context: context)
        } else if upper.hasPrefix("RCPT TO:") {
            send("250 2.1.5 Ok\r\n", context: context)
        } else if upper == "DATA" {
            inData = true
            send("354 End data with <CR><LF>.<CR><LF>\r\n", context: context)
        } else if upper == "QUIT" {
            send("221 2.0.0 Bye\r\n", context: context)
            context.close(promise: nil)
        } else {
            send("500 5.5.1 Unknown command\r\n", context: context)
        }
    }

    private func send(_ string: String, context: ChannelHandlerContext) {
        var buffer = context.channel.allocator.buffer(capacity: string.utf8.count)
        buffer.writeString(string)
        context.writeAndFlush(wrapOutboundOut(buffer), promise: nil)
    }
}

// Test-only certificate material copied from Hummingbird's Apache-2.0 test
// fixture (SAN: `hummingbird.codes`).
private enum SMTPLocalTLSCertificate {
    static let authority = """
    -----BEGIN CERTIFICATE-----
    MIIDZDCCAkwCCQD0NlEDBAHjqjANBgkqhkiG9w0BAQsFADB0MQswCQYDVQQGEwJV
    SzESMBAGA1UECAwJRWRpbmJ1cmdoMRIwEAYDVQQHDAlFZGluYnVyZ2gxFDASBgNV
    BAoMC0h1bW1pbmdiaXJkMQswCQYDVQQLDAJDQTEaMBgGA1UEAwwRaHVtbWluZ2Jp
    cmQuY29kZXMwHhcNMjUwMTI3MDg1NTM5WhcNMzAwMTI2MDg1NTM5WjB0MQswCQYD
    VQQGEwJVSzESMBAGA1UECAwJRWRpbmJ1cmdoMRIwEAYDVQQHDAlFZGluYnVyZ2gx
    FDASBgNVBAoMC0h1bW1pbmdiaXJkMQswCQYDVQQLDAJDQTEaMBgGA1UEAwwRaHVt
    bWluZ2JpcmQuY29kZXMwggEiMA0GCSqGSIb3DQEBAQUAA4IBDwAwggEKAoIBAQDI
    uzaSit8quh4TvdVPAT0QqH6gYluhsGgVjU+w55E+Yx698Os44IE5pudYiI/ufo2a
    Ttc14uNqx15/irz6xWHYlPrAoBaH6Q14gs4Zw7ZPh1ngx8/JqzEwJ523a+CPCc73
    Q9VdwjfN09C9DpkRpym6Kuoo3+h9/StgTmf1izf5fyNKtr1sWlRAps1H1AZpFP0B
    K/qxCXC/oOfRzjeaQ+vw/vdEA4w998ePX0CaCkDOa/aQKZEFsjJ5w3xEhRipgzPw
    6pMdNhvrL/MzSwJvdt9Y2EjXzhlqj6H+JU8tCseUf8u1ij0Mv6ux+oBCBmRUs2vm
    CROEulZKLPAubjGUqi89AgMBAAEwDQYJKoZIhvcNAQELBQADggEBALkJRZaH6GtK
    fyFP3PnTdu319XShP6feBz1v0XlTGSJYA+ufE8fruoJoB+a/AonB0BqNnt5UUBL3
    fz3z3GEcEHiu9h83bq7vRnKYTyflqKn7YMtQegRMROLFmtPyPOvZTWt0OCKR2OwP
    OFAdj8yblVy/rYetoOBGjvX2H9UuAn9w+3fDbWExPD4BEyeEoZnMh9xUgXau8GMu
    bhQmaGE4lDGL8XU6a2M+XkI+YdwKQs+HviT2Cmv3QwCfBZuMnOD4U4+tcnYlz3q2
    O67quuvn46uQFcgxaZwuzQ2vVBzSWSj5JA2GDej4UQipGFLkoLtXdckiJI0LFkHr
    jGFTl9ts7yg=
    -----END CERTIFICATE-----
    """

    static let certificate = """
    -----BEGIN CERTIFICATE-----
    MIIDuzCCAqOgAwIBAgIJAIKDFx1aQwi8MA0GCSqGSIb3DQEBCwUAMHQxCzAJBgNV
    BAYTAlVLMRIwEAYDVQQIDAlFZGluYnVyZ2gxEjAQBgNVBAcMCUVkaW5idXJnaDEU
    MBIGA1UECgwLSHVtbWluZ2JpcmQxCzAJBgNVBAsMAkNBMRowGAYDVQQDDBFodW1t
    aW5nYmlyZC5jb2RlczAeFw0yNTAxMjcwODU1MzlaFw0zMDAxMjYwODU1MzlaMHgx
    CzAJBgNVBAYTAlVLMRIwEAYDVQQIDAlFZGluYnVyZ2gxEjAQBgNVBAcMCUVkaW5i
    dXJnaDEUMBIGA1UECgwLSHVtbWluZ2JpcmQxDzANBgNVBAsMBlNlcnZlcjEaMBgG
    A1UEAwwRaHVtbWluZ2JpcmQuY29kZXMwggEiMA0GCSqGSIb3DQEBAQUAA4IBDwAw
    ggEKAoIBAQChAarpHioO8b3MVwPFOPq+1YEFAeLZxOXnPRPof+qT0apRsYsDpQQu
    hPWF6fvW1HcpkAGCb9e935Sx172FqHCfAMKI7JaNPn1+wZNAHd0d4tho8bgONdkf
    s9XQZcVLRbc4Gym14sIcfKEOsPUDJISXYQ2nNprSgBVb709SO/JxpTTugJAeAqyW
    bln4db98LpaXNoakaL9py1yUgkosD2GLJl8maueR7Aimf40MmOaVZvvTce11raVg
    iUZtz3CkOdzFLFdQSP9CczkM7Bon8+RyXgM7BUpF9bXu8dL7kRkSu5E9S6bR8CR5
    lwBtoXzw6187GBThVc0R9hiYM/e6cjIHAgMBAAGjTDBKMAsGA1UdDwQEAwIFoDAd
    BgNVHSUEFjAUBggrBgEFBQcDAQYIKwYBBQUHAwIwHAYDVR0RBBUwE4IRaHVtbWlu
    Z2JpcmQuY29kZXMwDQYJKoZIhvcNAQELBQADggEBACGATnuWnyBK97EeiI+c+8QK
    Aqr9DCt2NQDrC/RIjPgTMfQ3GFWB+8O2rdr2EwGSVj7ovdw8T8LNvccg8P8B6CFL
    E2oPftWghIg5o23BnO5IovpbQKeDien9oUwiEloYvVc6k221Ah3iC/mW9VYJeFYd
    29fhSypXao0mWnzl8CKeB665XX9Q64wRL6tzoiFzRVJCCfF3cQytpI2FzuWmkJfJ
    ECf8CLOYAK3Ko218h14e02J3T1ZMbXJa8mSAG32HqRpABxxfBZdi88XsA6h8qKT/
    dTF/dRScAjFXwxAwFIUVCqct+IfGokUHvkij73bCIJNZL79kRZh2MrndM/OOkNw=
    -----END CERTIFICATE-----
    """

    static let privateKey = """
    -----BEGIN PRIVATE KEY-----
    MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQChAarpHioO8b3M
    VwPFOPq+1YEFAeLZxOXnPRPof+qT0apRsYsDpQQuhPWF6fvW1HcpkAGCb9e935Sx
    172FqHCfAMKI7JaNPn1+wZNAHd0d4tho8bgONdkfs9XQZcVLRbc4Gym14sIcfKEO
    sPUDJISXYQ2nNprSgBVb709SO/JxpTTugJAeAqyWbln4db98LpaXNoakaL9py1yU
    gkosD2GLJl8maueR7Aimf40MmOaVZvvTce11raVgiUZtz3CkOdzFLFdQSP9CczkM
    7Bon8+RyXgM7BUpF9bXu8dL7kRkSu5E9S6bR8CR5lwBtoXzw6187GBThVc0R9hiY
    M/e6cjIHAgMBAAECggEABBDdtwta9oumRl3AK5/XvS/5FR5KE0PEpoVFVm68hsUZ
    rvxzzUDCjUYwSRRylqdA5xzK3PdkFFhsEd2n3JM3XNyRDRIkbyav1p6e0FSwu8t5
    uZS5GCrF8+X/tUaMp+z3xoPxFrXGPx/qlUtktJKcgpIh3SIk4MH5SBwP/byjz7jZ
    DfqDIbVG07PCwXe0LEmd8AEGT6vOXULG5SBkTwz/7BSdzgKvDWIgCDjIdDAahdhW
    LSIn9FT1xDeCeOimFwA4ZdM96ZnFlLJwP4WBmqUWgKfsXBc+Oa8ZDlmsDEkhmzCy
    mBNDOxJVgJ5YOURTpTRPeMoDBxkQbQ1V5MRJng9q0QKBgQDRrVORq74LqtgMOb9o
    Ff2T3z/RE1PzW8jlXnrK3lBcW4Ivt4N4xmFCSWlW7PBTtkCGJfSMZA1MNkK1sBl7
    L2FWqh6KymTdBCedsGFrwNiaVXmJWtUimxS3OAFr4/mJWYIIwz43wzXsxhmSOQD+
    T3/kquDCtYq1cvPHtOdTgu/26QKBgQDEk7BNdIZw0TM8YprdC+OiaO05juXEnp2+
    ObKCVDH0KJjpQ9OfqhppMOBG/RP34zGX8c7iJ0uRIgjlIhTHkeDQp974ei8geCTK
    PI90/fhO8pkkpLJZVPreAdj7502jyFYuy79FjQQRMUVOF3YgCYc3kf9aqWGsGT7O
    KkVP3GUrbwKBgFEC37vzmBzX6Fto4GwtuuisI/L6vb/T4Z3FUDobhP76GCWpiLFc
    LG25AWslZoFhdDKgbYjki0K74DBklqPCnaAnYF+NbUT7evbxE+LXApk2lxubraeO
    NYXIrLvrvBj2LUiHbv2KfcY6j9ywC5M2UhqebvKrw6jxfgDWA15/w4kpAoGAK682
    asAOcFvNKwouqBjQSXNP5I6g+QTWwUNJLDVRtJShBpWQHddLbzzxWlU7bscKal3O
    P+vDm0kY+PKN85uzfisQHd/pQSnx4w96QeF+oOzAo6gGClwcM+HtOm24j0EiBdw5
    cVdZJAjzAdus4Im9htfnC1rA3eHuVxqFtK2hvfkCgYEAttVDzfbXDWo4X4g5ZvON
    7ZAldvxQuHhb5JDPwfWR3H/W99tUma5T8e4UhSOU+7dng3xE+LK2aLJXZN6H4VsR
    GeLymDyXs3JLtJyO4JvRp6C+acALua/pyLfeJj+Mk+A+76bmAftqcJ2e7rzp/EgH
    7VbyN0IbfqD+MmEjFat0hRw=
    -----END PRIVATE KEY-----
    """

    static func serverConfiguration() throws -> TLSConfiguration {
        let certificate = try NIOSSLCertificate(
            bytes: [UInt8](certificate.utf8),
            format: .pem
        )
        let privateKey = try NIOSSLPrivateKey(
            bytes: [UInt8](privateKey.utf8),
            format: .pem
        )
        return TLSConfiguration.makeServerConfiguration(
            certificateChain: [.certificate(certificate)],
            privateKey: .privateKey(privateKey)
        )
    }
}
