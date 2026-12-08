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

// The BoringSSL interop for ML-DSA, in one place. It is used by:
//  - `Crypto`, for `MLDSA65` / `MLDSA87` on platforms without CryptoKit, and
//  - `CryptoExtras`, for `_MLDSA65` / `_MLDSA87` on every platform, including Apple
//    platforms whose CryptoKit predates ML-DSA.
// The bodies below were moved unchanged from Crypto's `MLDSA_boring.swift.gyb`; only the
// error type (`CryptoBoringWrapperError`) and the type names differ.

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
package enum BoringSSLMLDSA {
    /// The size of the seed in bytes.
    package static let seedByteCount = 32
}

/// A ML-DSA-65 private key held by BoringSSL.
@available(macOS 10.15, iOS 13, watchOS 6, tvOS 13, macCatalyst 13, visionOS 1.0, *)
package final class BoringSSLMLDSA65PrivateKey {
    fileprivate var key: MLDSA65_private_key
    package private(set) var seed: Data

    /// Initialize a ML-DSA-65 private key from a random seed.
    package init() throws {
        // We have to initialize all members before `self` is captured by the closure
        self.key = .init()
        self.seed = Data()

        self.seed = try withUnsafeTemporaryAllocation(
            of: UInt8.self,
            capacity: BoringSSLMLDSA.seedByteCount
        ) { seedPtr in
            try withUnsafeTemporaryAllocation(
                of: UInt8.self,
                capacity: BoringSSLMLDSA65PublicKey.byteCount
            ) { publicKeyPtr in
                guard
                    CCryptoBoringSSL_MLDSA65_generate_key(
                        publicKeyPtr.baseAddress,
                        seedPtr.baseAddress,
                        &self.key
                    ) == 1
                else {
                    throw CryptoBoringWrapperError.internalBoringSSLError()
                }

                return Data(bytes: seedPtr.baseAddress!, count: BoringSSLMLDSA.seedByteCount)
            }
        }
    }

    /// Initialize a ML-DSA-65 private key from a seed.
    ///
    /// - Parameter seedRepresentation: The seed to use to generate the private key.
    ///
    /// - Throws: `CryptoBoringWrapperError.incorrectKeySize` if the seed is not 32 bytes long.
    package init(seedRepresentation: some DataProtocol) throws {
        guard seedRepresentation.count == BoringSSLMLDSA.seedByteCount else {
            throw CryptoBoringWrapperError.incorrectKeySize
        }

        self.key = .init()
        self.seed = Data(seedRepresentation)

        guard
            self.seed.withUnsafeBytes({ seedPtr in
                CCryptoBoringSSL_MLDSA65_private_key_from_seed(
                    &self.key,
                    seedPtr.baseAddress,
                    BoringSSLMLDSA.seedByteCount
                )
            }) == 1
        else {
            throw CryptoBoringWrapperError.internalBoringSSLError()
        }
    }

    /// The public key associated with this private key.
    package var publicKey: BoringSSLMLDSA65PublicKey {
        BoringSSLMLDSA65PublicKey(privateKey: self)
    }

    /// Generate a signature for the given data.
    ///
    /// - Parameters:
    ///   - data: The message to sign.
    ///   - context: The context to use for the signature.
    ///
    /// - Returns: The signature of the message.
    package func signature<D: DataProtocol, C: DataProtocol>(for data: D, context: C?) throws -> Data {
        var signature = Data(repeating: 0, count: Self.signatureByteCount)

        let rc: CInt = signature.withUnsafeMutableBytes { signaturePtr in
            let bytes: ContiguousBytes = data.regions.count == 1 ? data.regions.first! : Array(data)
            return bytes.withUnsafeBytes { dataPtr in
                context.withUnsafeBytes { contextPtr in
                    CCryptoBoringSSL_MLDSA65_sign(
                        signaturePtr.baseAddress,
                        &self.key,
                        dataPtr.baseAddress,
                        dataPtr.count,
                        contextPtr.baseAddress,
                        contextPtr.count
                    )
                }
            }
        }

        guard rc == 1 else {
            throw CryptoBoringWrapperError.internalBoringSSLError()
        }

        return signature
    }

    /// The size of the private key in bytes.
    package static let byteCount = Int(MLDSA65_PRIVATE_KEY_BYTES)

    /// The size of the signature in bytes.
    package static let signatureByteCount = Int(MLDSA65_SIGNATURE_BYTES)
}

/// A ML-DSA-65 public key held by BoringSSL.
@available(macOS 10.15, iOS 13, watchOS 6, tvOS 13, macCatalyst 13, visionOS 1.0, *)
package final class BoringSSLMLDSA65PublicKey {
    private var key: MLDSA65_public_key

    package init(privateKey: BoringSSLMLDSA65PrivateKey) {
        self.key = .init()
        CCryptoBoringSSL_MLDSA65_public_from_private(&self.key, &privateKey.key)
    }

    /// Initialize a ML-DSA-65 public key from a raw representation.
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
                guard CCryptoBoringSSL_MLDSA65_parse_public_key(&self.key, &cbs) == 1 else {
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
        CCryptoBoringSSL_MLDSA65_marshal_public_key(&cbb, &self.key)
        return Data(bytes: CCryptoBoringSSL_CBB_data(&cbb), count: CCryptoBoringSSL_CBB_len(&cbb))
    }

    /// Verify a signature for the given data.
    ///
    /// - Parameters:
    ///   - signature: The signature to verify.
    ///   - data: The message to verify the signature against.
    ///   - context: The context to use for the signature verification.
    ///
    /// - Returns: `true` if the signature is valid, `false` otherwise.
    package func isValidSignature<S: DataProtocol, D: DataProtocol, C: DataProtocol>(
        _ signature: S,
        for data: D,
        context: C?
    ) -> Bool {
        let signatureBytes: ContiguousBytes =
            signature.regions.count == 1 ? signature.regions.first! : Array(signature)
        return signatureBytes.withUnsafeBytes { signaturePtr in
            let dataBytes: ContiguousBytes = data.regions.count == 1 ? data.regions.first! : Array(data)
            let rc: CInt = dataBytes.withUnsafeBytes { dataPtr in
                context.withUnsafeBytes { contextPtr in
                    CCryptoBoringSSL_MLDSA65_verify(
                        &self.key,
                        signaturePtr.baseAddress,
                        signaturePtr.count,
                        dataPtr.baseAddress,
                        dataPtr.count,
                        contextPtr.baseAddress,
                        contextPtr.count
                    )
                }
            }
            return rc == 1
        }
    }

    /// The size of the public key in bytes.
    package static let byteCount = Int(MLDSA65_PUBLIC_KEY_BYTES)
}

/// A ML-DSA-87 private key held by BoringSSL.
@available(macOS 10.15, iOS 13, watchOS 6, tvOS 13, macCatalyst 13, visionOS 1.0, *)
package final class BoringSSLMLDSA87PrivateKey {
    fileprivate var key: MLDSA87_private_key
    package private(set) var seed: Data

    /// Initialize a ML-DSA-87 private key from a random seed.
    package init() throws {
        // We have to initialize all members before `self` is captured by the closure
        self.key = .init()
        self.seed = Data()

        self.seed = try withUnsafeTemporaryAllocation(
            of: UInt8.self,
            capacity: BoringSSLMLDSA.seedByteCount
        ) { seedPtr in
            try withUnsafeTemporaryAllocation(
                of: UInt8.self,
                capacity: BoringSSLMLDSA87PublicKey.byteCount
            ) { publicKeyPtr in
                guard
                    CCryptoBoringSSL_MLDSA87_generate_key(
                        publicKeyPtr.baseAddress,
                        seedPtr.baseAddress,
                        &self.key
                    ) == 1
                else {
                    throw CryptoBoringWrapperError.internalBoringSSLError()
                }

                return Data(bytes: seedPtr.baseAddress!, count: BoringSSLMLDSA.seedByteCount)
            }
        }
    }

    /// Initialize a ML-DSA-87 private key from a seed.
    ///
    /// - Parameter seedRepresentation: The seed to use to generate the private key.
    ///
    /// - Throws: `CryptoBoringWrapperError.incorrectKeySize` if the seed is not 32 bytes long.
    package init(seedRepresentation: some DataProtocol) throws {
        guard seedRepresentation.count == BoringSSLMLDSA.seedByteCount else {
            throw CryptoBoringWrapperError.incorrectKeySize
        }

        self.key = .init()
        self.seed = Data(seedRepresentation)

        guard
            self.seed.withUnsafeBytes({ seedPtr in
                CCryptoBoringSSL_MLDSA87_private_key_from_seed(
                    &self.key,
                    seedPtr.baseAddress,
                    BoringSSLMLDSA.seedByteCount
                )
            }) == 1
        else {
            throw CryptoBoringWrapperError.internalBoringSSLError()
        }
    }

    /// The public key associated with this private key.
    package var publicKey: BoringSSLMLDSA87PublicKey {
        BoringSSLMLDSA87PublicKey(privateKey: self)
    }

    /// Generate a signature for the given data.
    ///
    /// - Parameters:
    ///   - data: The message to sign.
    ///   - context: The context to use for the signature.
    ///
    /// - Returns: The signature of the message.
    package func signature<D: DataProtocol, C: DataProtocol>(for data: D, context: C?) throws -> Data {
        var signature = Data(repeating: 0, count: Self.signatureByteCount)

        let rc: CInt = signature.withUnsafeMutableBytes { signaturePtr in
            let bytes: ContiguousBytes = data.regions.count == 1 ? data.regions.first! : Array(data)
            return bytes.withUnsafeBytes { dataPtr in
                context.withUnsafeBytes { contextPtr in
                    CCryptoBoringSSL_MLDSA87_sign(
                        signaturePtr.baseAddress,
                        &self.key,
                        dataPtr.baseAddress,
                        dataPtr.count,
                        contextPtr.baseAddress,
                        contextPtr.count
                    )
                }
            }
        }

        guard rc == 1 else {
            throw CryptoBoringWrapperError.internalBoringSSLError()
        }

        return signature
    }

    /// The size of the private key in bytes.
    package static let byteCount = Int(MLDSA87_PRIVATE_KEY_BYTES)

    /// The size of the signature in bytes.
    package static let signatureByteCount = Int(MLDSA87_SIGNATURE_BYTES)
}

/// A ML-DSA-87 public key held by BoringSSL.
@available(macOS 10.15, iOS 13, watchOS 6, tvOS 13, macCatalyst 13, visionOS 1.0, *)
package final class BoringSSLMLDSA87PublicKey {
    private var key: MLDSA87_public_key

    package init(privateKey: BoringSSLMLDSA87PrivateKey) {
        self.key = .init()
        CCryptoBoringSSL_MLDSA87_public_from_private(&self.key, &privateKey.key)
    }

    /// Initialize a ML-DSA-87 public key from a raw representation.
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
                guard CCryptoBoringSSL_MLDSA87_parse_public_key(&self.key, &cbs) == 1 else {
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
        CCryptoBoringSSL_MLDSA87_marshal_public_key(&cbb, &self.key)
        return Data(bytes: CCryptoBoringSSL_CBB_data(&cbb), count: CCryptoBoringSSL_CBB_len(&cbb))
    }

    /// Verify a signature for the given data.
    ///
    /// - Parameters:
    ///   - signature: The signature to verify.
    ///   - data: The message to verify the signature against.
    ///   - context: The context to use for the signature verification.
    ///
    /// - Returns: `true` if the signature is valid, `false` otherwise.
    package func isValidSignature<S: DataProtocol, D: DataProtocol, C: DataProtocol>(
        _ signature: S,
        for data: D,
        context: C?
    ) -> Bool {
        let signatureBytes: ContiguousBytes =
            signature.regions.count == 1 ? signature.regions.first! : Array(signature)
        return signatureBytes.withUnsafeBytes { signaturePtr in
            let dataBytes: ContiguousBytes = data.regions.count == 1 ? data.regions.first! : Array(data)
            let rc: CInt = dataBytes.withUnsafeBytes { dataPtr in
                context.withUnsafeBytes { contextPtr in
                    CCryptoBoringSSL_MLDSA87_verify(
                        &self.key,
                        signaturePtr.baseAddress,
                        signaturePtr.count,
                        dataPtr.baseAddress,
                        dataPtr.count,
                        contextPtr.baseAddress,
                        contextPtr.count
                    )
                }
            }
            return rc == 1
        }
    }

    /// The size of the public key in bytes.
    package static let byteCount = Int(MLDSA87_PUBLIC_KEY_BYTES)
}

extension Optional where Wrapped: DataProtocol {
    /// Moved with the ML-DSA code: `Crypto` has the same internal helper, so this one stays file-private.
    fileprivate func withUnsafeBytes<ReturnValue>(
        _ body: (UnsafeRawBufferPointer) throws -> ReturnValue
    ) rethrows -> ReturnValue {
        if let self {
            let bytes: ContiguousBytes = self.regions.count == 1 ? self.regions.first! : Array(self)
            return try bytes.withUnsafeBytes { try body($0) }
        } else {
            return try body(UnsafeRawBufferPointer(start: nil, count: 0))
        }
    }
}
