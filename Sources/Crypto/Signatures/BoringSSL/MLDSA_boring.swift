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

#if canImport(CryptoKit)
@_exported import CryptoKit
#else
#if hasFeature(SourceWarningControl)
@diagnose(ImplementationOnlyDeprecated, as: ignored) @_implementationOnly import CCryptoBoringSSL
#else
@_implementationOnly import CCryptoBoringSSL
#endif
import CryptoBoringWrapper
#if canImport(FoundationEssentials)
import FoundationEssentials
#else
import Foundation
#endif

@available(macOS 10.15, iOS 13, watchOS 6, tvOS 13, macCatalyst 13, visionOS 1.0, *)
extension MLDSA65 {
    /// A ML-DSA-65 private key.
    struct InternalPrivateKey: @unchecked Sendable {
        private var backing: BoringSSLMLDSA65PrivateKey

        /// Initialize a ML-DSA-65 private key from a random seed.
        init() throws {
            self.backing = try mappingWrapperErrors { try BoringSSLMLDSA65PrivateKey() }
        }

        /// Initialize a ML-DSA-65 private key from a seed.
        ///
        /// - Parameter seedRepresentation: The seed to use to generate the private key.
        ///
        /// - Throws: `CryptoKitError.incorrectKeySize` if the seed is not 32 bytes long.
        init(seedRepresentation: some DataProtocol) throws {
            self.backing = try mappingWrapperErrors {
                try BoringSSLMLDSA65PrivateKey(seedRepresentation: seedRepresentation)
            }
        }

        /// The seed from which this private key was generated.
        var seedRepresentation: Data {
            self.backing.seed
        }

        /// The public key associated with this private key.
        var publicKey: InternalPublicKey {
            InternalPublicKey(backing: self.backing.publicKey)
        }

        /// Generate a signature for the given data.
        ///
        /// - Parameter data: The message to sign.
        ///
        /// - Returns: The signature of the message.
        func signature<D: DataProtocol>(for data: D) throws -> Data {
            let context: Data? = nil
            return try mappingWrapperErrors { try self.backing.signature(for: data, context: context) }
        }

        /// Generate a signature for the given data.
        ///
        /// - Parameters:
        ///   - data: The message to sign.
        ///   - context: The context to use for the signature.
        ///
        /// - Returns: The signature of the message.
        func signature<D: DataProtocol, C: DataProtocol>(for data: D, context: C) throws -> Data {
            try mappingWrapperErrors { try self.backing.signature(for: data, context: context) }
        }

        /// The size of the private key in bytes.
        static let byteCount = BoringSSLMLDSA65PrivateKey.byteCount
    }
}

@available(macOS 10.15, iOS 13, watchOS 6, tvOS 13, macCatalyst 13, visionOS 1.0, *)
extension MLDSA65 {
    /// A ML-DSA-65 public key.
    struct InternalPublicKey: @unchecked Sendable {
        private var backing: BoringSSLMLDSA65PublicKey

        fileprivate init(backing: BoringSSLMLDSA65PublicKey) {
            self.backing = backing
        }

        /// Initialize a ML-DSA-65 public key from a raw representation.
        ///
        /// - Parameter rawRepresentation: The public key bytes.
        ///
        /// - Throws: `CryptoKitError.incorrectKeySize` if the raw representation is not the correct size.
        init(rawRepresentation: some DataProtocol) throws {
            self.backing = try mappingWrapperErrors {
                try BoringSSLMLDSA65PublicKey(rawRepresentation: rawRepresentation)
            }
        }

        /// The raw binary representation of the public key.
        var rawRepresentation: Data {
            self.backing.rawRepresentation
        }

        /// Verify a signature for the given data.
        ///
        /// - Parameters:
        ///   - signature: The signature to verify.
        ///   - data: The message to verify the signature against.
        ///
        /// - Returns: `true` if the signature is valid, `false` otherwise.
        func isValidSignature<S: DataProtocol, D: DataProtocol>(_ signature: S, for data: D) -> Bool {
            let context: Data? = nil
            return self.backing.isValidSignature(signature, for: data, context: context)
        }

        /// Verify a signature for the given data.
        ///
        /// - Parameters:
        ///   - signature: The signature to verify.
        ///   - data: The message to verify the signature against.
        ///   - context: The context to use for the signature verification.
        ///
        /// - Returns: `true` if the signature is valid, `false` otherwise.
        func isValidSignature<S: DataProtocol, D: DataProtocol, C: DataProtocol>(
            _ signature: S,
            for data: D,
            context: C
        ) -> Bool {
            self.backing.isValidSignature(signature, for: data, context: context)
        }

        /// The size of the public key in bytes.
        static let byteCount = BoringSSLMLDSA65PublicKey.byteCount
    }
}

@available(macOS 10.15, iOS 13, watchOS 6, tvOS 13, macCatalyst 13, visionOS 1.0, *)
extension MLDSA87 {
    /// A ML-DSA-87 private key.
    struct InternalPrivateKey: @unchecked Sendable {
        private var backing: BoringSSLMLDSA87PrivateKey

        /// Initialize a ML-DSA-87 private key from a random seed.
        init() throws {
            self.backing = try mappingWrapperErrors { try BoringSSLMLDSA87PrivateKey() }
        }

        /// Initialize a ML-DSA-87 private key from a seed.
        ///
        /// - Parameter seedRepresentation: The seed to use to generate the private key.
        ///
        /// - Throws: `CryptoKitError.incorrectKeySize` if the seed is not 32 bytes long.
        init(seedRepresentation: some DataProtocol) throws {
            self.backing = try mappingWrapperErrors {
                try BoringSSLMLDSA87PrivateKey(seedRepresentation: seedRepresentation)
            }
        }

        /// The seed from which this private key was generated.
        var seedRepresentation: Data {
            self.backing.seed
        }

        /// The public key associated with this private key.
        var publicKey: InternalPublicKey {
            InternalPublicKey(backing: self.backing.publicKey)
        }

        /// Generate a signature for the given data.
        ///
        /// - Parameter data: The message to sign.
        ///
        /// - Returns: The signature of the message.
        func signature<D: DataProtocol>(for data: D) throws -> Data {
            let context: Data? = nil
            return try mappingWrapperErrors { try self.backing.signature(for: data, context: context) }
        }

        /// Generate a signature for the given data.
        ///
        /// - Parameters:
        ///   - data: The message to sign.
        ///   - context: The context to use for the signature.
        ///
        /// - Returns: The signature of the message.
        func signature<D: DataProtocol, C: DataProtocol>(for data: D, context: C) throws -> Data {
            try mappingWrapperErrors { try self.backing.signature(for: data, context: context) }
        }

        /// The size of the private key in bytes.
        static let byteCount = BoringSSLMLDSA87PrivateKey.byteCount
    }
}

@available(macOS 10.15, iOS 13, watchOS 6, tvOS 13, macCatalyst 13, visionOS 1.0, *)
extension MLDSA87 {
    /// A ML-DSA-87 public key.
    struct InternalPublicKey: @unchecked Sendable {
        private var backing: BoringSSLMLDSA87PublicKey

        fileprivate init(backing: BoringSSLMLDSA87PublicKey) {
            self.backing = backing
        }

        /// Initialize a ML-DSA-87 public key from a raw representation.
        ///
        /// - Parameter rawRepresentation: The public key bytes.
        ///
        /// - Throws: `CryptoKitError.incorrectKeySize` if the raw representation is not the correct size.
        init(rawRepresentation: some DataProtocol) throws {
            self.backing = try mappingWrapperErrors {
                try BoringSSLMLDSA87PublicKey(rawRepresentation: rawRepresentation)
            }
        }

        /// The raw binary representation of the public key.
        var rawRepresentation: Data {
            self.backing.rawRepresentation
        }

        /// Verify a signature for the given data.
        ///
        /// - Parameters:
        ///   - signature: The signature to verify.
        ///   - data: The message to verify the signature against.
        ///
        /// - Returns: `true` if the signature is valid, `false` otherwise.
        func isValidSignature<S: DataProtocol, D: DataProtocol>(_ signature: S, for data: D) -> Bool {
            let context: Data? = nil
            return self.backing.isValidSignature(signature, for: data, context: context)
        }

        /// Verify a signature for the given data.
        ///
        /// - Parameters:
        ///   - signature: The signature to verify.
        ///   - data: The message to verify the signature against.
        ///   - context: The context to use for the signature verification.
        ///
        /// - Returns: `true` if the signature is valid, `false` otherwise.
        func isValidSignature<S: DataProtocol, D: DataProtocol, C: DataProtocol>(
            _ signature: S,
            for data: D,
            context: C
        ) -> Bool {
            self.backing.isValidSignature(signature, for: data, context: context)
        }

        /// The size of the public key in bytes.
        static let byteCount = BoringSSLMLDSA87PublicKey.byteCount
    }
}

enum MLDSA {
    /// The size of the seed in bytes.
    static let seedByteCount = BoringSSLMLDSA.seedByteCount
}

/// Maps the shared BoringSSL wrapper's errors to the `CryptoKitError` values this file threw before
/// the ML-DSA interop moved to `CryptoBoringWrapper`.
@available(macOS 10.15, iOS 13, watchOS 6, tvOS 13, macCatalyst 13, visionOS 1.0, *)
private func mappingWrapperErrors<T>(_ body: () throws -> T) throws -> T {
    do {
        return try body()
    } catch CryptoBoringWrapperError.incorrectKeySize {
        throw CryptoKitError.incorrectKeySize
    } catch CryptoBoringWrapperError.underlyingCoreCryptoError(let errorCode) {
        throw CryptoKitError.underlyingCoreCryptoError(error: errorCode)
    }
}

#endif  // canImport(CryptoKit)
