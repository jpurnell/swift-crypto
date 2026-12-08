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

/// `_MLKEM768` / `_MLKEM1024` need only the `KEM` types (macOS 14 / iOS 17), so these tests run on
/// Apple OSes that have no `MLKEM768`.
final class _MLKEMTests: XCTestCase {
    private struct KeyGenVector: Decodable {
        let dz: String
        let pk: String
    }

    /// Wycheproof `mlkem_test_schema.json` shape: decapsulation from a seed, with the expected secret.
    private struct WycheproofGroup: Codable {
        let parameterSet: String
        let tests: [Case]

        struct Case: Codable {
            let tcId: Int
            let seed: String
            let ek: String?
            let c: String
            let K: String
            let result: String
        }
    }

    private func vectors(_ name: String) throws -> [KeyGenVector] {
        let url = try XCTUnwrap(Bundle.module.url(forResource: name, withExtension: "json"))
        return try JSONDecoder().decode([KeyGenVector].self, from: Data(contentsOf: url))
    }

    func testMLKEM768KeyGenKAT() throws {
        guard #available(macOS 14.0, iOS 17.0, watchOS 10.0, tvOS 17.0, macCatalyst 17.0, visionOS 1.0, *) else {
            throw XCTSkip("_MLKEM needs the KEM types: macOS 14+, iOS 17+, watchOS 10+, tvOS 17+")
        }
        let tests = try vectors("MLKEM768_BSSLKAT")
        XCTAssertEqual(tests.count, 100)
        for test in tests {
            let key = try _MLKEM768.PrivateKey(seedRepresentation: Data(hexString: test.dz))
            XCTAssertEqual(key.publicKey.rawRepresentation, try Data(hexString: test.pk))
            XCTAssertEqual(key.seedRepresentation, try Data(hexString: test.dz))
        }
    }

    func testMLKEM1024KeyGenKAT() throws {
        guard #available(macOS 14.0, iOS 17.0, watchOS 10.0, tvOS 17.0, macCatalyst 17.0, visionOS 1.0, *) else {
            throw XCTSkip("_MLKEM needs the KEM types: macOS 14+, iOS 17+, watchOS 10+, tvOS 17+")
        }
        let tests = try vectors("MLKEM1024_BSSLKAT")
        XCTAssertEqual(tests.count, 100)
        for test in tests {
            let key = try _MLKEM1024.PrivateKey(seedRepresentation: Data(hexString: test.dz))
            XCTAssertEqual(key.publicKey.rawRepresentation, try Data(hexString: test.pk))
        }
    }

    func testMLKEM768RoundTripAndSizes() throws {
        guard #available(macOS 14.0, iOS 17.0, watchOS 10.0, tvOS 17.0, macCatalyst 17.0, visionOS 1.0, *) else {
            throw XCTSkip("_MLKEM needs the KEM types: macOS 14+, iOS 17+, watchOS 10+, tvOS 17+")
        }
        let key = try _MLKEM768.PrivateKey.generate()
        XCTAssertEqual(key.seedRepresentation.count, 64)
        XCTAssertEqual(key.publicKey.rawRepresentation.count, 1184)
        let result = try key.publicKey.encapsulate()
        XCTAssertEqual(result.encapsulated.count, 1088)
        XCTAssertEqual(result.sharedSecret.bitCount, 256)
        XCTAssertEqual(try key.decapsulate(result.encapsulated), result.sharedSecret)

        let published = try _MLKEM768.PublicKey(rawRepresentation: key.publicKey.rawRepresentation)
        let second = try published.encapsulate()
        XCTAssertEqual(try key.decapsulate(second.encapsulated), second.sharedSecret)
        XCTAssertNotEqual(second.encapsulated, result.encapsulated)
    }

    func testMLKEM1024RoundTripAndSizes() throws {
        guard #available(macOS 14.0, iOS 17.0, watchOS 10.0, tvOS 17.0, macCatalyst 17.0, visionOS 1.0, *) else {
            throw XCTSkip("_MLKEM needs the KEM types: macOS 14+, iOS 17+, watchOS 10+, tvOS 17+")
        }
        let key = try _MLKEM1024.PrivateKey()
        XCTAssertEqual(key.publicKey.rawRepresentation.count, 1568)
        let result = try key.publicKey.encapsulate()
        XCTAssertEqual(result.encapsulated.count, 1568)
        XCTAssertEqual(try key.decapsulate(result.encapsulated), result.sharedSecret)
        let restored = try _MLKEM1024.PrivateKey(seedRepresentation: key.seedRepresentation)
        XCTAssertEqual(try restored.decapsulate(result.encapsulated), result.sharedSecret)
    }

    /// ML-KEM uses implicit rejection: a wrong key or a tampered ciphertext yields an unrelated secret, not an error.
    func testImplicitRejection() throws {
        guard #available(macOS 14.0, iOS 17.0, watchOS 10.0, tvOS 17.0, macCatalyst 17.0, visionOS 1.0, *) else {
            throw XCTSkip("_MLKEM needs the KEM types: macOS 14+, iOS 17+, watchOS 10+, tvOS 17+")
        }
        let key = try _MLKEM1024.PrivateKey()
        let result = try key.publicKey.encapsulate()
        XCTAssertNotEqual(try _MLKEM1024.PrivateKey().decapsulate(result.encapsulated), result.sharedSecret)
        var tampered = result.encapsulated
        tampered[0] ^= 1
        XCTAssertNotEqual(try key.decapsulate(tampered), result.sharedSecret)
    }

    func testIncorrectSizesThrow() throws {
        guard #available(macOS 14.0, iOS 17.0, watchOS 10.0, tvOS 17.0, macCatalyst 17.0, visionOS 1.0, *) else {
            throw XCTSkip("_MLKEM needs the KEM types: macOS 14+, iOS 17+, watchOS 10+, tvOS 17+")
        }
        // Pattern-matched: CryptoKitError's Equatable conformance needs macOS 14.4.
        XCTAssertThrowsError(try _MLKEM768.PrivateKey(seedRepresentation: Data(count: 32))) { error in
            guard case .incorrectKeySize? = error as? CryptoKitError else {
                return XCTFail("expected CryptoKitError.incorrectKeySize, got \(error)")
            }
        }
        XCTAssertThrowsError(try _MLKEM1024.PublicKey(rawRepresentation: Data(count: 1184))) { error in
            guard case .incorrectKeySize? = error as? CryptoKitError else {
                return XCTFail("expected CryptoKitError.incorrectKeySize, got \(error)")
            }
        }
        let key = try _MLKEM768.PrivateKey()
        XCTAssertThrowsError(try key.decapsulate(Data(count: 1087))) { error in
            guard case .incorrectParameterSize? = error as? CryptoKitError else {
                return XCTFail("expected CryptoKitError.incorrectParameterSize, got \(error)")
            }
        }
    }

    func testSeedWithPublicKeyConsistencyCheck() throws {
        guard #available(macOS 14.0, iOS 17.0, watchOS 10.0, tvOS 17.0, macCatalyst 17.0, visionOS 1.0, *) else {
            throw XCTSkip("_MLKEM needs the KEM types: macOS 14+, iOS 17+, watchOS 10+, tvOS 17+")
        }
        let key768 = try _MLKEM768.PrivateKey()
        let same768 = try _MLKEM768.PrivateKey(
            seedRepresentation: key768.seedRepresentation,
            publicKey: key768.publicKey
        )
        XCTAssertEqual(same768.publicKey.rawRepresentation, key768.publicKey.rawRepresentation)
        let unchecked768 = try _MLKEM768.PrivateKey(seedRepresentation: key768.seedRepresentation, publicKey: nil)
        XCTAssertEqual(unchecked768.publicKey.rawRepresentation, key768.publicKey.rawRepresentation)
        // Pattern-matched: CryptoKitError's Equatable conformance needs macOS 14.4.
        XCTAssertThrowsError(
            try _MLKEM768.PrivateKey(
                seedRepresentation: key768.seedRepresentation,
                publicKey: try _MLKEM768.PrivateKey().publicKey
            )
        ) { error in
            guard case .unwrapFailure? = error as? CryptoKitError else {
                return XCTFail("expected CryptoKitError.unwrapFailure, got \(error)")
            }
        }

        let key1024 = try _MLKEM1024.PrivateKey()
        let same1024 = try _MLKEM1024.PrivateKey(
            seedRepresentation: key1024.seedRepresentation,
            publicKey: key1024.publicKey
        )
        XCTAssertEqual(same1024.publicKey.rawRepresentation, key1024.publicKey.rawRepresentation)
        XCTAssertThrowsError(
            try _MLKEM1024.PrivateKey(
                seedRepresentation: key1024.seedRepresentation,
                publicKey: try _MLKEM1024.PrivateKey().publicKey
            )
        ) { error in
            guard case .unwrapFailure? = error as? CryptoKitError else {
                return XCTFail("expected CryptoKitError.unwrapFailure, got \(error)")
            }
        }
        // The size check still comes first.
        XCTAssertThrowsError(
            try _MLKEM1024.PrivateKey(seedRepresentation: Data(count: 32), publicKey: key1024.publicKey)
        ) { error in
            guard case .incorrectKeySize? = error as? CryptoKitError else {
                return XCTFail("expected CryptoKitError.incorrectKeySize, got \(error)")
            }
        }
    }

    // Wycheproof decapsulation vectors (FIPS 203 known answers, implicit-rejection cases, and
    // wrong-length seeds and ciphertexts). They start from the seed, so they need no fixed-entropy
    // encapsulation, which BoringSSL does not offer.
    func testMLKEM768WycheproofDecapsulation() throws {
        guard #available(macOS 14.0, iOS 17.0, watchOS 10.0, tvOS 17.0, macCatalyst 17.0, visionOS 1.0, *) else {
            throw XCTSkip("_MLKEM needs the KEM types: macOS 14+, iOS 17+, watchOS 10+, tvOS 17+")
        }
        var valid = 0
        var invalid = 0
        try wycheproofTest(jsonName: "mlkem_768_test") { (group: WycheproofGroup) in
            XCTAssertEqual(group.parameterSet, "ML-KEM-768")
            for test in group.tests {
                let seed = try Data(hexString: test.seed)
                let ciphertext = try Data(hexString: test.c)
                if test.result == "valid" {
                    let key = try _MLKEM768.PrivateKey(seedRepresentation: seed)
                    if let ek = test.ek {
                        XCTAssertEqual(key.publicKey.rawRepresentation, try Data(hexString: ek), "tcId \(test.tcId)")
                    }
                    let expected = SymmetricKey(data: try Data(hexString: test.K))
                    XCTAssertEqual(try key.decapsulate(ciphertext), expected, "tcId \(test.tcId)")
                    valid += 1
                } else {
                    XCTAssertThrowsError(
                        try _MLKEM768.PrivateKey(seedRepresentation: seed).decapsulate(ciphertext),
                        "tcId \(test.tcId)"
                    )
                    invalid += 1
                }
            }
        }
        XCTAssertEqual(valid, 161)
        XCTAssertEqual(invalid, 40)
    }

    func testMLKEM1024WycheproofDecapsulation() throws {
        guard #available(macOS 14.0, iOS 17.0, watchOS 10.0, tvOS 17.0, macCatalyst 17.0, visionOS 1.0, *) else {
            throw XCTSkip("_MLKEM needs the KEM types: macOS 14+, iOS 17+, watchOS 10+, tvOS 17+")
        }
        var valid = 0
        var invalid = 0
        try wycheproofTest(jsonName: "mlkem_1024_test") { (group: WycheproofGroup) in
            XCTAssertEqual(group.parameterSet, "ML-KEM-1024")
            for test in group.tests {
                let seed = try Data(hexString: test.seed)
                let ciphertext = try Data(hexString: test.c)
                if test.result == "valid" {
                    let key = try _MLKEM1024.PrivateKey(seedRepresentation: seed)
                    if let ek = test.ek {
                        XCTAssertEqual(key.publicKey.rawRepresentation, try Data(hexString: ek), "tcId \(test.tcId)")
                    }
                    let expected = SymmetricKey(data: try Data(hexString: test.K))
                    XCTAssertEqual(try key.decapsulate(ciphertext), expected, "tcId \(test.tcId)")
                    valid += 1
                } else {
                    XCTAssertThrowsError(
                        try _MLKEM1024.PrivateKey(seedRepresentation: seed).decapsulate(ciphertext),
                        "tcId \(test.tcId)"
                    )
                    invalid += 1
                }
            }
        }
        XCTAssertEqual(valid, 162)
        XCTAssertEqual(invalid, 40)
    }

    #if !canImport(Darwin) || canImport(CryptoKit, _version: 324.0.4)
    func testInteroperatesWithMLKEM() throws {
        guard #available(iOS 19.0, macOS 16.0, watchOS 12.0, tvOS 19.0, visionOS 3.0, *) else {
            throw XCTSkip("MLKEM is only available on iOS 19.0+, macOS 16.0+, watchOS 12.0+, tvOS 19.0+, visionOS 3.0+")
        }
        // Ours encapsulates to theirs, and theirs to ours, for both sizes.
        let theirs768 = try MLKEM768.PrivateKey()
        let toTheirs768 = try _MLKEM768.PublicKey(theirs768.publicKey).encapsulate()
        XCTAssertEqual(try theirs768.decapsulate(toTheirs768.encapsulated), toTheirs768.sharedSecret)

        let ours768 = try _MLKEM768.PrivateKey()
        let toOurs768 = try MLKEM768.PublicKey(ours768.publicKey).encapsulate()
        XCTAssertEqual(try ours768.decapsulate(toOurs768.encapsulated), toOurs768.sharedSecret)

        let theirs1024 = try MLKEM1024.PrivateKey()
        let toTheirs1024 = try _MLKEM1024.PublicKey(theirs1024.publicKey).encapsulate()
        XCTAssertEqual(try theirs1024.decapsulate(toTheirs1024.encapsulated), toTheirs1024.sharedSecret)

        let ours1024 = try _MLKEM1024.PrivateKey()
        let toOurs1024 = try MLKEM1024.PublicKey(ours1024.publicKey).encapsulate()
        XCTAssertEqual(try ours1024.decapsulate(toOurs1024.encapsulated), toOurs1024.sharedSecret)

        let sameSeed = try MLKEM1024.PrivateKey(seedRepresentation: ours1024.seedRepresentation, publicKey: nil)
        XCTAssertEqual(sameSeed.publicKey.rawRepresentation, ours1024.publicKey.rawRepresentation)
    }
    #endif
}
