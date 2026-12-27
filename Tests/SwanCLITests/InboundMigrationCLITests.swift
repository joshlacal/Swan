import ArgumentParser
import Foundation
import SwanAccounts
import SwanSQLite
import SwanStorage
@testable import swan
import XCTest

final class InboundMigrationCLITests: XCTestCase {
    private func temporaryDirectory() throws -> URL {
        let root = FileManager.default.temporaryDirectory
            .appending(path: "InboundMigrationCLITests-\(UUID().uuidString)")
        try FileManager.default.createDirectory(
            at: root,
            withIntermediateDirectories: true,
            attributes: [.posixPermissions: 0o700]
        )
        return root
    }

    private func writeOwnerOnlySecret(_ data: Data, to url: URL) throws {
        let encoded = data.base64EncodedString()
            .replacingOccurrences(of: "+", with: "-")
            .replacingOccurrences(of: "/", with: "_")
            .replacingOccurrences(of: "=", with: "")
        try Data(encoded.utf8).write(to: url)
        try FileManager.default.setAttributes(
            [.posixPermissions: 0o600],
            ofItemAtPath: url.path
        )
    }

    func testAvailableUserDomainsParsingNormalizesAndRejectsInvalid() throws {
        XCTAssertEqual(try SwanCommand.Serve.parseAvailableUserDomains([]), [])
        XCTAssertEqual(
            try SwanCommand.Serve.parseAvailableUserDomains(["swan.place"]),
            [".swan.place"]
        )
        XCTAssertEqual(
            try SwanCommand.Serve.parseAvailableUserDomains([
                ".SWAN.PLACE",
                "alpha.swan.place, .swan.place",
            ]),
            [".swan.place", ".alpha.swan.place"]
        )

        for invalid in [
            [""],
            ["   "],
            ["localhost"],
            ["com"],
            ["bad domain.example"],
            ["swan.place,"],
        ] {
            XCTAssertThrowsError(
                try SwanCommand.Serve.parseAvailableUserDomains(invalid),
                "expected refusal for \(invalid)"
            ) { error in
                XCTAssertTrue(error is ValidationError, "\(error)")
            }
        }
    }

    func testInboundMigrationStartupInterlocks() throws {
        let root = try temporaryDirectory()
        defer { try? FileManager.default.removeItem(at: root) }

        let inviteSecretFile = root.appending(path: "invite-secret")
        let kekFile = root.appending(path: "account-kek")
        try writeOwnerOnlySecret(Data(repeating: 0x31, count: 32), to: inviteSecretFile)
        try writeOwnerOnlySecret(Data(repeating: 0x42, count: 32), to: kekFile)

        // Disabled with no options -> nil.
        XCTAssertNil(try SwanCommand.Serve.preflightInboundMigrationStartupMaterial(
            enabled: false,
            enableLegacySessions: false,
            enablePublicRepositoryMutations: false,
            secretFile: nil,
            fallbackSignupSecretFile: nil,
            kekFile: nil,
            fallbackSignupKEKFile: nil,
            fallbackPublicKEKFile: nil,
            kekID: nil,
            fallbackSignupKEKID: nil,
            fallbackPublicKEKID: nil,
            keyDirectory: nil,
            fallbackSignupKeyDirectory: nil,
            fallbackPublicKeyDirectory: nil,
            plcOrigin: nil,
            plcLaboratory: false
        ))

        // Stray option when disabled -> refused.
        XCTAssertThrowsError(try SwanCommand.Serve.preflightInboundMigrationStartupMaterial(
            enabled: false,
            enableLegacySessions: true,
            enablePublicRepositoryMutations: true,
            secretFile: inviteSecretFile.path,
            fallbackSignupSecretFile: nil,
            kekFile: nil,
            fallbackSignupKEKFile: nil,
            fallbackPublicKEKFile: nil,
            kekID: nil,
            fallbackSignupKEKID: nil,
            fallbackPublicKEKID: nil,
            keyDirectory: nil,
            fallbackSignupKeyDirectory: nil,
            fallbackPublicKeyDirectory: nil,
            plcOrigin: nil,
            plcLaboratory: false
        )) { error in
            XCTAssertTrue(error is ValidationError, "\(error)")
        }

        // Enabled without legacy sessions -> refused.
        XCTAssertThrowsError(try SwanCommand.Serve.preflightInboundMigrationStartupMaterial(
            enabled: true,
            enableLegacySessions: false,
            enablePublicRepositoryMutations: true,
            secretFile: inviteSecretFile.path,
            fallbackSignupSecretFile: nil,
            kekFile: kekFile.path,
            fallbackSignupKEKFile: nil,
            fallbackPublicKEKFile: nil,
            kekID: nil,
            fallbackSignupKEKID: nil,
            fallbackPublicKEKID: nil,
            keyDirectory: nil,
            fallbackSignupKeyDirectory: nil,
            fallbackPublicKeyDirectory: nil,
            plcOrigin: nil,
            plcLaboratory: false
        )) { error in
            XCTAssertTrue((error as? ValidationError)?.message.contains("--enable-legacy-sessions") == true)
        }

        // Enabled without public repository mutations (uploadBlob) -> refused.
        XCTAssertThrowsError(try SwanCommand.Serve.preflightInboundMigrationStartupMaterial(
            enabled: true,
            enableLegacySessions: true,
            enablePublicRepositoryMutations: false,
            secretFile: inviteSecretFile.path,
            fallbackSignupSecretFile: nil,
            kekFile: kekFile.path,
            fallbackSignupKEKFile: nil,
            fallbackPublicKEKFile: nil,
            kekID: nil,
            fallbackSignupKEKID: nil,
            fallbackPublicKEKID: nil,
            keyDirectory: nil,
            fallbackSignupKeyDirectory: nil,
            fallbackPublicKeyDirectory: nil,
            plcOrigin: nil,
            plcLaboratory: false
        )) { error in
            XCTAssertTrue((error as? ValidationError)?.message.contains("--enable-public-repository-mutations") == true)
        }

        // Enabled without invite secret -> refused.
        XCTAssertThrowsError(try SwanCommand.Serve.preflightInboundMigrationStartupMaterial(
            enabled: true,
            enableLegacySessions: true,
            enablePublicRepositoryMutations: true,
            secretFile: nil,
            fallbackSignupSecretFile: nil,
            kekFile: kekFile.path,
            fallbackSignupKEKFile: nil,
            fallbackPublicKEKFile: nil,
            kekID: nil,
            fallbackSignupKEKID: nil,
            fallbackPublicKEKID: nil,
            keyDirectory: nil,
            fallbackSignupKeyDirectory: nil,
            fallbackPublicKeyDirectory: nil,
            plcOrigin: nil,
            plcLaboratory: false
        )) { error in
            XCTAssertTrue((error as? ValidationError)?.message.contains("secret-file") == true)
        }

        // Enabled without KEK -> refused.
        XCTAssertThrowsError(try SwanCommand.Serve.preflightInboundMigrationStartupMaterial(
            enabled: true,
            enableLegacySessions: true,
            enablePublicRepositoryMutations: true,
            secretFile: inviteSecretFile.path,
            fallbackSignupSecretFile: nil,
            kekFile: nil,
            fallbackSignupKEKFile: nil,
            fallbackPublicKEKFile: nil,
            kekID: nil,
            fallbackSignupKEKID: nil,
            fallbackPublicKEKID: nil,
            keyDirectory: nil,
            fallbackSignupKeyDirectory: nil,
            fallbackPublicKeyDirectory: nil,
            plcOrigin: nil,
            plcLaboratory: false
        )) { error in
            XCTAssertTrue((error as? ValidationError)?.message.contains("account-kek-file") == true)
        }

        // Fallback to --signup-secret-file and --public-account-kek-file succeeds.
        let material = try XCTUnwrap(try SwanCommand.Serve.preflightInboundMigrationStartupMaterial(
            enabled: true,
            enableLegacySessions: true,
            enablePublicRepositoryMutations: true,
            secretFile: nil,
            fallbackSignupSecretFile: inviteSecretFile.path,
            kekFile: nil,
            fallbackSignupKEKFile: nil,
            fallbackPublicKEKFile: kekFile.path,
            kekID: nil,
            fallbackSignupKEKID: nil,
            fallbackPublicKEKID: "primary",
            keyDirectory: nil,
            fallbackSignupKeyDirectory: nil,
            fallbackPublicKeyDirectory: root.appending(path: "keys").path,
            plcOrigin: "http://127.0.0.1:41234",
            plcLaboratory: true
        ))
        XCTAssertEqual(material.plcConfiguration.origin.absoluteString, "http://127.0.0.1:41234")
        XCTAssertEqual(material.keyDirectoryPath, root.appending(path: "keys").path)
    }

    func testServeOptionParsingForInboundMigrationAndAvailableDomains() throws {
        let parsed = try SwanCommand.parseAsRoot([
            "serve",
            "--available-user-domains", ".swan.place",
            "--available-user-domains", "alpha.swan.place",
            "--enable-legacy-sessions",
            "--enable-public-repository-mutations",
            "--enable-inbound-migration",
            "--inbound-migration-secret-file", "/run/secrets/invite",
            "--inbound-migration-account-kek-file", "/run/secrets/kek",
            "--inbound-migration-plc-origin", "https://plc.directory",
        ])
        let serve = try XCTUnwrap(parsed as? SwanCommand.Serve)
        XCTAssertTrue(serve.enableInboundMigration)
        XCTAssertEqual(
            try SwanCommand.Serve.parseAvailableUserDomains(serve.availableUserDomains),
            [".swan.place", ".alpha.swan.place"]
        )
        XCTAssertEqual(serve.inboundMigrationSecretFile, "/run/secrets/invite")
        XCTAssertEqual(serve.inboundMigrationAccountKEKFile, "/run/secrets/kek")
        XCTAssertEqual(serve.inboundMigrationPLCOrigin, "https://plc.directory")
    }

    func testCreateInviteAndListInvitesCLI() async throws {
        let executable = try SwanCLITestExecutable.require()
        let root = try temporaryDirectory()
        defer { try? FileManager.default.removeItem(at: root) }

        let dataDir = root.appending(path: "data")
        try FileManager.default.createDirectory(
            at: dataDir,
            withIntermediateDirectories: true,
            attributes: [.posixPermissions: 0o700]
        )
        let inviteSecretBytes = Data(repeating: 0x5A, count: 32)
        let inviteSecretFile = root.appending(path: "signup-secret")
        let operatorSecretFile = root.appending(path: "operator-secret")
        try writeOwnerOnlySecret(inviteSecretBytes, to: inviteSecretFile)
        try writeOwnerOnlySecret(Data(repeating: 0x77, count: 32), to: operatorSecretFile)

        // Mint an invite via the real CLI binary.
        let createOutput = try runSwanCLI(
            executable: executable,
            arguments: [
                "account", "create-invite",
                "--data-directory", dataDir.path,
                "--signup-secret-file", inviteSecretFile.path,
                "--operator-secret-file", operatorSecretFile.path,
                "--expires-in-hours", "24",
            ]
        )
        let createdJSON = try XCTUnwrap(
            try JSONSerialization.jsonObject(with: createOutput) as? [String: Any]
        )
        let code = try XCTUnwrap(createdJSON["code"] as? String)
        XCTAssertFalse(code.isEmpty)
        XCTAssertNotNil(createdJSON["expiresAt"] as? String)

        // Verify the stored digest validates the minted code and rejects garbage.
        let control = try await SQLiteControlDatabase(dataDirectory: dataDir)
        let inviteService = SignupInviteService(secret: try SignupSecret(inviteSecretBytes))
        let expectedDigest = try inviteService.digest(code: code)
        let wrongDigest = try inviteService.digest(code: "not-the-issued-code")
        let hasExpected = try await control.hasAvailableSignupInvite(digest: expectedDigest, now: Date())
        let hasWrong = try await control.hasAvailableSignupInvite(digest: wrongDigest, now: Date())
        try await control.close()
        XCTAssertTrue(hasExpected)
        XCTAssertFalse(hasWrong)

        // List invites via CLI and verify only the redacted digest prefix is emitted.
        let listOutput = try runSwanCLI(
            executable: executable,
            arguments: [
                "account", "list-invites",
                "--data-directory", dataDir.path,
                "--operator-secret-file", operatorSecretFile.path,
            ]
        )
        let listText = String(decoding: listOutput, as: UTF8.self)
        XCTAssertFalse(listText.contains(code), "raw invite code must never be persisted or listed")
        let listJSON = try XCTUnwrap(
            try JSONSerialization.jsonObject(with: listOutput) as? [String: Any]
        )
        let invites = try XCTUnwrap(listJSON["invites"] as? [[String: Any]])
        XCTAssertEqual(invites.count, 1)
        let expectedPrefix = String(expectedDigest.map { String(format: "%02x", $0) }.joined().prefix(12))
        XCTAssertEqual(invites[0]["digestPrefix"] as? String, expectedPrefix)
        XCTAssertNil(invites[0]["redeemedAt"])
    }

    func testServeRefusesInboundMigrationPLCLaboratoryOnPublicOrigin() throws {
        let executable = try SwanCLITestExecutable.require()
        let root = try temporaryDirectory()
        defer { try? FileManager.default.removeItem(at: root) }

        let unusedDataDir = root.appending(path: "unused-data")
        let inviteSecretFile = root.appending(path: "invite-secret")
        let kekFile = root.appending(path: "account-kek")
        let legacyKeyFile = root.appending(path: "legacy-session-key")
        let oauthServerKeyFile = root.appending(path: "oauth-server-key")
        try writeOwnerOnlySecret(Data(repeating: 0x31, count: 32), to: inviteSecretFile)
        try writeOwnerOnlySecret(Data(repeating: 0x42, count: 32), to: kekFile)
        try writeOwnerOnlySecret(Data(repeating: 0x53, count: 32), to: legacyKeyFile)
        try writeOwnerOnlySecret(Data(repeating: 0x64, count: 32), to: oauthServerKeyFile)

        let process = Process()
        process.executableURL = executable
        process.arguments = [
            "serve",
            "--data-directory", unusedDataDir.path,
            "--public-url", "https://swan.catbird.blue",
            "--oauth-server-key-file", oauthServerKeyFile.path,
            "--enable-legacy-sessions",
            "--legacy-session-signing-key-file", legacyKeyFile.path,
            "--legacy-session-account-kek-file", kekFile.path,
            "--enable-public-repository-mutations",
            "--public-account-kek-file", kekFile.path,
            "--enable-inbound-migration",
            "--inbound-migration-secret-file", inviteSecretFile.path,
            "--inbound-migration-account-kek-file", kekFile.path,
            "--inbound-migration-plc-origin", "http://127.0.0.1:41234",
            "--inbound-migration-plc-laboratory",
        ]
        let stdout = Pipe()
        let stderr = Pipe()
        process.standardOutput = stdout
        process.standardError = stderr
        try process.run()
        process.waitUntilExit()

        let errText = String(decoding: stderr.fileHandleForReading.readDataToEndOfFile(), as: UTF8.self)
        XCTAssertNotEqual(process.terminationStatus, 0)
        XCTAssertTrue(errText.contains("--inbound-migration-plc-laboratory"), errText)
        XCTAssertTrue(errText.contains("--public-url"), errText)
        XCTAssertFalse(
            FileManager.default.fileExists(atPath: unusedDataDir.path),
            "refused public-origin boot must exit before creating data directory"
        )
    }

    private func runSwanCLI(executable: URL, arguments: [String]) throws -> Data {
        let process = Process()
        process.executableURL = executable
        process.arguments = arguments
        let stdout = Pipe()
        let stderr = Pipe()
        process.standardOutput = stdout
        process.standardError = stderr
        try process.run()
        process.waitUntilExit()
        let outData = stdout.fileHandleForReading.readDataToEndOfFile()
        let errData = stderr.fileHandleForReading.readDataToEndOfFile()
        XCTAssertEqual(
            process.terminationStatus,
            0,
            "swan \(arguments.joined(separator: " ")) failed: \(String(decoding: errData, as: UTF8.self))"
        )
        return outData
    }
}
