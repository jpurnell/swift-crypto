//===----------------------------------------------------------------------===//
//
// This source file is part of the SwiftCrypto open source project
//
// Copyright (c) 2026 Apple Inc. and the SwiftCrypto project authors
// Licensed under Apache License v2.0
//
// See LICENSE.txt for license information
// See CONTRIBUTORS.txt for the list of SwiftCrypto project authors
//
// SPDX-License-Identifier: Apache-2.0
//
//===----------------------------------------------------------------------===//

import Crypto
import CryptoExtras
import XCTest

#if canImport(FoundationEssentials)
import FoundationEssentials
#else
import Foundation
#endif

/// `_MLDSA65` / `_MLDSA87` run on every platform, so none of these tests skip on older Apple OSes.
final class _MLDSATests: XCTestCase {
    /// Wycheproof ML-DSA verify-file shape. Defined here rather than reusing `MLDSATests`' types,
    /// which are compiled only against SDKs that have CryptoKit's ML-DSA.
    struct WycheproofGroup: Codable {
        let publicKey: String
        let tests: [Case]

        struct Case: Codable {
            let msg, sig: String
            let result: String
            let flags: [String]
            let ctx: String?
        }
    }

    private struct KeyGenVector: Decodable {
        let seed: String
        let pk: String
    }

    private func vectors(_ name: String) throws -> [KeyGenVector] {
        let url = try XCTUnwrap(Bundle.module.url(forResource: name, withExtension: "json"))
        return try JSONDecoder().decode([KeyGenVector].self, from: Data(contentsOf: url))
    }

    private func bytes(_ hex: String) throws -> Data {
        var data = Data()
        var index = hex.startIndex
        while index < hex.endIndex {
            let next = try XCTUnwrap(hex.index(index, offsetBy: 2, limitedBy: hex.endIndex))
            data.append(try XCTUnwrap(UInt8(hex[index..<next], radix: 16)))
            index = next
        }
        return data
    }

    func testMLDSA65KeyGenKAT() throws {
        let tests = try vectors("MLDSA65_KeyGen_KAT")
        XCTAssertFalse(tests.isEmpty)
        for test in tests {
            let key = try _MLDSA65.PrivateKey(seedRepresentation: bytes(test.seed))
            XCTAssertEqual(key.publicKey.rawRepresentation, try bytes(test.pk))
        }
    }

    func testMLDSA87KeyGenKAT() throws {
        let tests = try vectors("MLDSA87_KeyGen_KAT")
        XCTAssertFalse(tests.isEmpty)
        for test in tests {
            let key = try _MLDSA87.PrivateKey(seedRepresentation: bytes(test.seed))
            XCTAssertEqual(key.publicKey.rawRepresentation, try bytes(test.pk))
        }
    }

    func testMLDSA65SignVerify() throws {
        let key = try _MLDSA65.PrivateKey()
        let message = Data("ML-DSA-65".utf8)
        let context = Data("context".utf8)
        let signature = try key.signature(for: message, context: context)
        XCTAssertEqual(signature.count, 3309)
        XCTAssertEqual(key.publicKey.rawRepresentation.count, 1952)
        XCTAssertTrue(key.publicKey.isValidSignature(signature, for: message, context: context))
        XCTAssertFalse(key.publicKey.isValidSignature(signature, for: message))
        XCTAssertFalse(key.publicKey.isValidSignature(signature, for: Data("other".utf8), context: context))
        XCTAssertTrue(key.publicKey.isValidSignature(try key.signature(for: message), for: message))
    }

    func testMLDSA87SignVerify() throws {
        let key = try _MLDSA87.PrivateKey()
        let message = Data("ML-DSA-87".utf8)
        let context = Data("context".utf8)
        let signature = try key.signature(for: message, context: context)
        XCTAssertEqual(signature.count, 4627)
        XCTAssertEqual(key.publicKey.rawRepresentation.count, 2592)
        XCTAssertTrue(key.publicKey.isValidSignature(signature, for: message, context: context))
        XCTAssertFalse(key.publicKey.isValidSignature(signature, for: message, context: Data("other".utf8)))
        XCTAssertFalse(try _MLDSA87.PrivateKey().publicKey.isValidSignature(signature, for: message, context: context))

        var tampered = signature
        tampered[0] ^= 1
        XCTAssertFalse(key.publicKey.isValidSignature(tampered, for: message, context: context))
        XCTAssertFalse(key.publicKey.isValidSignature(signature.dropLast(), for: message, context: context))
    }

    func testSeedWithPublicKeyConsistencyCheck() throws {
        let key65 = try _MLDSA65.PrivateKey()
        let same65 = try _MLDSA65.PrivateKey(seedRepresentation: key65.seedRepresentation, publicKey: key65.publicKey)
        XCTAssertEqual(same65.publicKey.rawRepresentation, key65.publicKey.rawRepresentation)
        let unchecked65 = try _MLDSA65.PrivateKey(seedRepresentation: key65.seedRepresentation, publicKey: nil)
        XCTAssertEqual(unchecked65.publicKey.rawRepresentation, key65.publicKey.rawRepresentation)
        // Pattern-matched: CryptoKitError's Equatable conformance needs macOS 14.4.
        XCTAssertThrowsError(
            try _MLDSA65.PrivateKey(
                seedRepresentation: key65.seedRepresentation,
                publicKey: try _MLDSA65.PrivateKey().publicKey
            )
        ) { error in
            guard case .unwrapFailure? = error as? CryptoKitError else {
                return XCTFail("expected CryptoKitError.unwrapFailure, got \(error)")
            }
        }

        let key87 = try _MLDSA87.PrivateKey()
        let same87 = try _MLDSA87.PrivateKey(seedRepresentation: key87.seedRepresentation, publicKey: key87.publicKey)
        XCTAssertEqual(same87.publicKey.rawRepresentation, key87.publicKey.rawRepresentation)
        XCTAssertThrowsError(
            try _MLDSA87.PrivateKey(
                seedRepresentation: key87.seedRepresentation,
                publicKey: try _MLDSA87.PrivateKey().publicKey
            )
        ) { error in
            guard case .unwrapFailure? = error as? CryptoKitError else {
                return XCTFail("expected CryptoKitError.unwrapFailure, got \(error)")
            }
        }
        // The size check still comes first.
        XCTAssertThrowsError(try _MLDSA87.PrivateKey(seedRepresentation: Data(count: 31), publicKey: key87.publicKey)) {
            error in
            guard case .incorrectKeySize? = error as? CryptoKitError else {
                return XCTFail("expected CryptoKitError.incorrectKeySize, got \(error)")
            }
        }
    }

    func testMLDSA87SeedAndPublicKeyRoundTrip() throws {
        let key = try _MLDSA87.PrivateKey()
        let restored = try _MLDSA87.PrivateKey(seedRepresentation: key.seedRepresentation)
        XCTAssertEqual(restored.publicKey.rawRepresentation, key.publicKey.rawRepresentation)
        let published = try _MLDSA87.PublicKey(rawRepresentation: key.publicKey.rawRepresentation)
        let message = Data("round trip".utf8)
        XCTAssertTrue(published.isValidSignature(try restored.signature(for: message), for: message))
    }

    func testIncorrectSizesThrowIncorrectKeySize() throws {
        // Pattern-matched: CryptoKitError's Equatable conformance needs macOS 14.4.
        XCTAssertThrowsError(try _MLDSA87.PrivateKey(seedRepresentation: Data(count: 31))) { error in
            guard case .incorrectKeySize? = error as? CryptoKitError else {
                return XCTFail("expected CryptoKitError.incorrectKeySize, got \(error)")
            }
        }
        XCTAssertThrowsError(try _MLDSA65.PublicKey(rawRepresentation: Data(count: 10))) { error in
            guard case .incorrectKeySize? = error as? CryptoKitError else {
                return XCTFail("expected CryptoKitError.incorrectKeySize, got \(error)")
            }
        }
    }

    #if !canImport(Darwin) || canImport(CryptoKit, _version: 324.0.4)
    func testInteroperatesWithMLDSA87() throws {
        guard #available(iOS 19.0, macOS 16.0, watchOS 12.0, tvOS 19.0, visionOS 3.0, *) else {
            throw XCTSkip(
                "MLDSA87 is only available on iOS 19.0+, macOS 16.0+, watchOS 12.0+, tvOS 19.0+, visionOS 3.0+"
            )
        }
        let message = Data("interop".utf8)
        let context = Data("ctx".utf8)

        let ours = try _MLDSA87.PrivateKey()
        let theirView = try MLDSA87.PublicKey(ours.publicKey)
        XCTAssertTrue(
            theirView.isValidSignature(
                try ours.signature(for: message, context: context),
                for: message,
                context: context
            )
        )

        let theirs = try MLDSA87.PrivateKey()
        let ourView = try _MLDSA87.PublicKey(theirs.publicKey)
        XCTAssertTrue(
            ourView.isValidSignature(
                try theirs.signature(for: message, context: context),
                for: message,
                context: context
            )
        )

        let sameSeed = try MLDSA87.PrivateKey(seedRepresentation: ours.seedRepresentation, publicKey: nil)
        XCTAssertEqual(sameSeed.publicKey.rawRepresentation, ours.publicKey.rawRepresentation)
    }
    #endif

    // Wycheproof verification vectors, the same files MLDSATests runs against MLDSA65/MLDSA87,
    // here with no OS-version gate.
    func testMLDSA65WycheproofVerifyFile() throws {
        var checked = 0
        try wycheproofTest(jsonName: "mldsa_65_verify_test") { (testGroup: WycheproofGroup) in
            let publicKey: _MLDSA65.PublicKey
            do {
                publicKey = try _MLDSA65.PublicKey(rawRepresentation: Data(hexString: testGroup.publicKey))
            } catch {
                if testGroup.tests.contains(where: { $0.flags.contains("IncorrectPublicKeyLength") }) { return }
                throw error
            }
            for test in testGroup.tests {
                let message = try Data(hexString: test.msg)
                let signature = try Data(hexString: test.sig)
                let context = try test.ctx.map { try Data(hexString: $0) }
                let valid =
                    context.map { publicKey.isValidSignature(signature, for: message, context: $0) }
                    ?? publicKey.isValidSignature(signature, for: message)
                XCTAssertEqual(valid, test.result == "valid", "signature \(test.sig.prefix(24))")
                checked += 1
            }
        }
        XCTAssertGreaterThan(checked, 0)
    }

    func testMLDSA87WycheproofVerifyFile() throws {
        var checked = 0
        try wycheproofTest(jsonName: "mldsa_87_verify_test") { (testGroup: WycheproofGroup) in
            let publicKey: _MLDSA87.PublicKey
            do {
                publicKey = try _MLDSA87.PublicKey(rawRepresentation: Data(hexString: testGroup.publicKey))
            } catch {
                if testGroup.tests.contains(where: { $0.flags.contains("IncorrectPublicKeyLength") }) { return }
                throw error
            }
            for test in testGroup.tests {
                let message = try Data(hexString: test.msg)
                let signature = try Data(hexString: test.sig)
                let context = try test.ctx.map { try Data(hexString: $0) }
                let valid =
                    context.map { publicKey.isValidSignature(signature, for: message, context: $0) }
                    ?? publicKey.isValidSignature(signature, for: message)
                XCTAssertEqual(valid, test.result == "valid", "signature \(test.sig.prefix(24))")
                checked += 1
            }
        }
        XCTAssertGreaterThan(checked, 0)
    }

    /// One key used from many threads at once: every signature must verify. Supports the
    /// `@unchecked Sendable` reasoning (the key is only read after initialization).
    func testConcurrentSigningAndVerifying() throws {
        let key = try _MLDSA87.PrivateKey()
        let publicKey = key.publicKey
        let failures = Atomic(0)
        DispatchQueue.concurrentPerform(iterations: 64) { i in
            let message = Data("message \(i)".utf8)
            let context = Data("ctx".utf8)
            guard let signature = try? key.signature(for: message, context: context),
                publicKey.isValidSignature(signature, for: message, context: context)
            else {
                failures.add(1)
                return
            }
        }
        XCTAssertEqual(failures.value, 0)
    }
}

/// A minimal lock-protected counter for the concurrency test.
private final class Atomic: @unchecked Sendable {
    private let lock = NSLock()
    private var count: Int
    init(_ value: Int) { self.count = value }
    func add(_ n: Int) {
        lock.lock()
        count += n
        lock.unlock()
    }
    var value: Int {
        lock.lock()
        defer { lock.unlock() }
        return count
    }
}
