//===----------------------------------------------------------------------===//
//
// This source file is part of the SwiftCrypto open source project
//
// Copyright (c) 2024 Apple Inc. and the SwiftCrypto project authors
// Licensed under Apache License v2.0
//
// See LICENSE.txt for license information
// See CONTRIBUTORS.txt for the list of SwiftCrypto project authors
//
// SPDX-License-Identifier: Apache-2.0
//
//===----------------------------------------------------------------------===//

// MARK: - Generated file, do NOT edit
// any edits of this file WILL be overwritten and thus discarded
// see section `gyb` in `README` for details.

// The BoringSSL interop for ML-KEM, in one place. It is used by:
//  - `Crypto`, for `MLKEM768` / `MLKEM1024` on platforms without CryptoKit, and
//  - `CryptoExtras`, for `_MLKEM768` / `_MLKEM1024` on every platform, including Apple
//    platforms whose CryptoKit predates ML-KEM.
// The bodies below were moved from Crypto's `MLKEM_boring.swift.gyb`. This module cannot see
// `SymmetricKey` or `KEM.EncapsulationResult`, so the shared secret is written into a buffer the
// caller provides (decapsulation) or lent to the caller's closure (encapsulation); the callers build
// those types. The encapsulation buffer is cleansed before it is released.

#if hasFeature(SourceWarningControl)
@diagnose(ImplementationOnlyDeprecated, as: ignored) @_implementationOnly import CCryptoBoringSSL
#else
@_implementationOnly import CCryptoBoringSSL
#endif
#if canImport(FoundationEssentials)
import FoundationEssentials
#else
import Foundation
#endif

@available(macOS 10.15, iOS 13, watchOS 6, tvOS 13, macCatalyst 13, visionOS 1.0, *)
package enum BoringSSLMLKEM {
    /// The size of the seed in bytes.
    package static let seedByteCount = 64

    /// The size of the shared secret in bytes.
    package static let sharedSecretByteCount = 32
}

/// A ML-KEM-768 private key held by BoringSSL.
@available(macOS 10.15, iOS 13, watchOS 6, tvOS 13, macCatalyst 13, visionOS 1.0, *)
package final class BoringSSLMLKEM768PrivateKey {
    fileprivate var key: MLKEM768_private_key
    package private(set) var seed: Data

    /// Initialize a ML-KEM-768 private key from a random seed.
    package init() {
        self.key = .init()
        self.seed = Data()

        self.seed = withUnsafeTemporaryAllocation(
            of: UInt8.self,
            capacity: BoringSSLMLKEM.seedByteCount
        ) { seedPtr in
            withUnsafeTemporaryAllocation(
                of: UInt8.self,
                capacity: BoringSSLMLKEM768PublicKey.byteCount
            ) { publicKeyPtr in
                CCryptoBoringSSL_MLKEM768_generate_key(
                    publicKeyPtr.baseAddress,
                    seedPtr.baseAddress,
                    &self.key
                )

                return Data(bytes: seedPtr.baseAddress!, count: BoringSSLMLKEM.seedByteCount)
            }
        }
    }

    /// Initialize a ML-KEM-768 private key from a seed.
    ///
    /// - Parameter seedRepresentation: The seed to use to generate the private key.
    ///
    /// - Throws: `CryptoBoringWrapperError.incorrectKeySize` if the seed is not 64 bytes long.
    package init(seedRepresentation: some DataProtocol) throws {
        guard seedRepresentation.count == BoringSSLMLKEM.seedByteCount else {
            throw CryptoBoringWrapperError.incorrectKeySize
        }

        self.key = .init()
        self.seed = Data(seedRepresentation)

        guard
            self.seed.withUnsafeBytes({ seedPtr in
                CCryptoBoringSSL_MLKEM768_private_key_from_seed(
                    &self.key,
                    seedPtr.baseAddress,
                    seedPtr.count
                )
            }) == 1
        else {
            throw CryptoBoringWrapperError.internalBoringSSLError()
        }
    }

    /// The public key associated with this private key.
    package var publicKey: BoringSSLMLKEM768PublicKey {
        BoringSSLMLKEM768PublicKey(privateKey: self)
    }

    /// Decapsulate a shared secret into a caller-provided buffer.
    ///
    /// - Parameters:
    ///   - encapsulated: The encapsulated shared secret.
    ///   - sharedSecret: At least 32 bytes, which receive the shared secret.
    ///
    /// - Throws: `CryptoBoringWrapperError.incorrectParameterSize` if the encapsulated shared secret
    ///   is not 1088 bytes long.
    package func decapsulate(
        _ encapsulated: some DataProtocol,
        into sharedSecret: UnsafeMutableRawBufferPointer
    ) throws {
        guard encapsulated.count == Self.ciphertextByteCount,
            sharedSecret.count >= BoringSSLMLKEM.sharedSecretByteCount
        else {
            throw CryptoBoringWrapperError.incorrectParameterSize
        }

        let bytes: ContiguousBytes =
            encapsulated.regions.count == 1
            ? encapsulated.regions.first!
            : Array(encapsulated)
        let rc: CInt = bytes.withUnsafeBytes { encapsulatedPtr in
            CCryptoBoringSSL_MLKEM768_decap(
                sharedSecret.baseAddress?.assumingMemoryBound(to: UInt8.self),
                encapsulatedPtr.baseAddress,
                encapsulatedPtr.count,
                &self.key
            )
        }

        guard rc == 1 else {
            throw CryptoBoringWrapperError.internalBoringSSLError()
        }
    }

    /// The size of the encapsulated shared secret in bytes.
    package static let ciphertextByteCount = Int(MLKEM768_CIPHERTEXT_BYTES)
}

/// A ML-KEM-768 public key held by BoringSSL.
@available(macOS 10.15, iOS 13, watchOS 6, tvOS 13, macCatalyst 13, visionOS 1.0, *)
package final class BoringSSLMLKEM768PublicKey {
    private var key: MLKEM768_public_key

    package init(privateKey: BoringSSLMLKEM768PrivateKey) {
        self.key = .init()
        CCryptoBoringSSL_MLKEM768_public_from_private(&self.key, &privateKey.key)
    }

    /// Initialize a ML-KEM-768 public key from a raw representation.
    ///
    /// - Parameter rawRepresentation: The public key bytes.
    ///
    /// - Throws: `CryptoBoringWrapperError.incorrectKeySize` if the raw representation is not the correct size.
    package init(rawRepresentation: some DataProtocol) throws {
        guard rawRepresentation.count == Self.byteCount else {
            throw CryptoBoringWrapperError.incorrectKeySize
        }

        self.key = .init()

        let bytes: ContiguousBytes =
            rawRepresentation.regions.count == 1
            ? rawRepresentation.regions.first!
            : Array(rawRepresentation)
        try bytes.withUnsafeBytes { rawBuffer in
            try rawBuffer.withMemoryRebound(to: UInt8.self) { buffer in
                var cbs = CBS(data: buffer.baseAddress, len: buffer.count)
                guard CCryptoBoringSSL_MLKEM768_parse_public_key(&self.key, &cbs) == 1 else {
                    throw CryptoBoringWrapperError.internalBoringSSLError()
                }
            }
        }
    }

    /// The raw binary representation of the public key.
    package var rawRepresentation: Data {
        var cbb = CBB()
        // The following BoringSSL functions can only fail on allocation failure, which we define as impossible.
        CCryptoBoringSSL_CBB_init(&cbb, Self.byteCount)
        defer { CCryptoBoringSSL_CBB_cleanup(&cbb) }
        CCryptoBoringSSL_MLKEM768_marshal_public_key(&cbb, &self.key)
        return Data(bytes: CCryptoBoringSSL_CBB_data(&cbb), count: CCryptoBoringSSL_CBB_len(&cbb))
    }

    /// Encapsulate a shared secret.
    ///
    /// The shared secret and its encapsulation are lent to `body`, which builds the result. The
    /// shared-secret buffer is cleansed before it is released.
    package func encapsulate<Result>(
        _ body: (_ sharedSecret: UnsafeRawBufferPointer, _ encapsulated: UnsafeRawBufferPointer) throws -> Result
    ) rethrows -> Result {
        try withUnsafeTemporaryAllocation(
            of: UInt8.self,
            capacity: BoringSSLMLKEM768PrivateKey.ciphertextByteCount
        ) { encapsulatedPtr in
            try withUnsafeTemporaryAllocation(
                of: UInt8.self,
                capacity: BoringSSLMLKEM.sharedSecretByteCount
            ) { secretPtr in
                defer { CCryptoBoringSSL_OPENSSL_cleanse(secretPtr.baseAddress, secretPtr.count) }
                CCryptoBoringSSL_MLKEM768_encap(
                    encapsulatedPtr.baseAddress,
                    secretPtr.baseAddress,
                    &self.key
                )
                return try body(UnsafeRawBufferPointer(secretPtr), UnsafeRawBufferPointer(encapsulatedPtr))
            }
        }
    }

    /// The size of the public key in bytes.
    package static let byteCount = Int(MLKEM768_PUBLIC_KEY_BYTES)
}

/// A ML-KEM-1024 private key held by BoringSSL.
@available(macOS 10.15, iOS 13, watchOS 6, tvOS 13, macCatalyst 13, visionOS 1.0, *)
package final class BoringSSLMLKEM1024PrivateKey {
    fileprivate var key: MLKEM1024_private_key
    package private(set) var seed: Data

    /// Initialize a ML-KEM-1024 private key from a random seed.
    package init() {
        self.key = .init()
        self.seed = Data()

        self.seed = withUnsafeTemporaryAllocation(
            of: UInt8.self,
            capacity: BoringSSLMLKEM.seedByteCount
        ) { seedPtr in
            withUnsafeTemporaryAllocation(
                of: UInt8.self,
                capacity: BoringSSLMLKEM1024PublicKey.byteCount
            ) { publicKeyPtr in
                CCryptoBoringSSL_MLKEM1024_generate_key(
                    publicKeyPtr.baseAddress,
                    seedPtr.baseAddress,
                    &self.key
                )

                return Data(bytes: seedPtr.baseAddress!, count: BoringSSLMLKEM.seedByteCount)
            }
        }
    }

    /// Initialize a ML-KEM-1024 private key from a seed.
    ///
    /// - Parameter seedRepresentation: The seed to use to generate the private key.
    ///
    /// - Throws: `CryptoBoringWrapperError.incorrectKeySize` if the seed is not 64 bytes long.
    package init(seedRepresentation: some DataProtocol) throws {
        guard seedRepresentation.count == BoringSSLMLKEM.seedByteCount else {
            throw CryptoBoringWrapperError.incorrectKeySize
        }

        self.key = .init()
        self.seed = Data(seedRepresentation)

        guard
            self.seed.withUnsafeBytes({ seedPtr in
                CCryptoBoringSSL_MLKEM1024_private_key_from_seed(
                    &self.key,
                    seedPtr.baseAddress,
                    seedPtr.count
                )
            }) == 1
        else {
            throw CryptoBoringWrapperError.internalBoringSSLError()
        }
    }

    /// The public key associated with this private key.
    package var publicKey: BoringSSLMLKEM1024PublicKey {
        BoringSSLMLKEM1024PublicKey(privateKey: self)
    }

    /// Decapsulate a shared secret into a caller-provided buffer.
    ///
    /// - Parameters:
    ///   - encapsulated: The encapsulated shared secret.
    ///   - sharedSecret: At least 32 bytes, which receive the shared secret.
    ///
    /// - Throws: `CryptoBoringWrapperError.incorrectParameterSize` if the encapsulated shared secret
    ///   is not 1568 bytes long.
    package func decapsulate(
        _ encapsulated: some DataProtocol,
        into sharedSecret: UnsafeMutableRawBufferPointer
    ) throws {
        guard encapsulated.count == Self.ciphertextByteCount,
            sharedSecret.count >= BoringSSLMLKEM.sharedSecretByteCount
        else {
            throw CryptoBoringWrapperError.incorrectParameterSize
        }

        let bytes: ContiguousBytes =
            encapsulated.regions.count == 1
            ? encapsulated.regions.first!
            : Array(encapsulated)
        let rc: CInt = bytes.withUnsafeBytes { encapsulatedPtr in
            CCryptoBoringSSL_MLKEM1024_decap(
                sharedSecret.baseAddress?.assumingMemoryBound(to: UInt8.self),
                encapsulatedPtr.baseAddress,
                encapsulatedPtr.count,
                &self.key
            )
        }

        guard rc == 1 else {
            throw CryptoBoringWrapperError.internalBoringSSLError()
        }
    }

    /// The size of the encapsulated shared secret in bytes.
    package static let ciphertextByteCount = Int(MLKEM1024_CIPHERTEXT_BYTES)
}

/// A ML-KEM-1024 public key held by BoringSSL.
@available(macOS 10.15, iOS 13, watchOS 6, tvOS 13, macCatalyst 13, visionOS 1.0, *)
package final class BoringSSLMLKEM1024PublicKey {
    private var key: MLKEM1024_public_key

    package init(privateKey: BoringSSLMLKEM1024PrivateKey) {
        self.key = .init()
        CCryptoBoringSSL_MLKEM1024_public_from_private(&self.key, &privateKey.key)
    }

    /// Initialize a ML-KEM-1024 public key from a raw representation.
    ///
    /// - Parameter rawRepresentation: The public key bytes.
    ///
    /// - Throws: `CryptoBoringWrapperError.incorrectKeySize` if the raw representation is not the correct size.
    package init(rawRepresentation: some DataProtocol) throws {
        guard rawRepresentation.count == Self.byteCount else {
            throw CryptoBoringWrapperError.incorrectKeySize
        }

        self.key = .init()

        let bytes: ContiguousBytes =
            rawRepresentation.regions.count == 1
            ? rawRepresentation.regions.first!
            : Array(rawRepresentation)
        try bytes.withUnsafeBytes { rawBuffer in
            try rawBuffer.withMemoryRebound(to: UInt8.self) { buffer in
                var cbs = CBS(data: buffer.baseAddress, len: buffer.count)
                guard CCryptoBoringSSL_MLKEM1024_parse_public_key(&self.key, &cbs) == 1 else {
                    throw CryptoBoringWrapperError.internalBoringSSLError()
                }
            }
        }
    }

    /// The raw binary representation of the public key.
    package var rawRepresentation: Data {
        var cbb = CBB()
        // The following BoringSSL functions can only fail on allocation failure, which we define as impossible.
        CCryptoBoringSSL_CBB_init(&cbb, Self.byteCount)
        defer { CCryptoBoringSSL_CBB_cleanup(&cbb) }
        CCryptoBoringSSL_MLKEM1024_marshal_public_key(&cbb, &self.key)
        return Data(bytes: CCryptoBoringSSL_CBB_data(&cbb), count: CCryptoBoringSSL_CBB_len(&cbb))
    }

    /// Encapsulate a shared secret.
    ///
    /// The shared secret and its encapsulation are lent to `body`, which builds the result. The
    /// shared-secret buffer is cleansed before it is released.
    package func encapsulate<Result>(
        _ body: (_ sharedSecret: UnsafeRawBufferPointer, _ encapsulated: UnsafeRawBufferPointer) throws -> Result
    ) rethrows -> Result {
        try withUnsafeTemporaryAllocation(
            of: UInt8.self,
            capacity: BoringSSLMLKEM1024PrivateKey.ciphertextByteCount
        ) { encapsulatedPtr in
            try withUnsafeTemporaryAllocation(
                of: UInt8.self,
                capacity: BoringSSLMLKEM.sharedSecretByteCount
            ) { secretPtr in
                defer { CCryptoBoringSSL_OPENSSL_cleanse(secretPtr.baseAddress, secretPtr.count) }
                CCryptoBoringSSL_MLKEM1024_encap(
                    encapsulatedPtr.baseAddress,
                    secretPtr.baseAddress,
                    &self.key
                )
                return try body(UnsafeRawBufferPointer(secretPtr), UnsafeRawBufferPointer(encapsulatedPtr))
            }
        }
    }

    /// The size of the public key in bytes.
    package static let byteCount = Int(MLKEM1024_PUBLIC_KEY_BYTES)
}
