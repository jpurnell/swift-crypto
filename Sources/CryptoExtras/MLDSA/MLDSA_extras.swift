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

// MARK: - Generated file, do NOT edit
// any edits of this file WILL be overwritten and thus discarded
// see section `gyb` in `README` for details.

import Crypto
import CryptoBoringWrapper
#if canImport(FoundationEssentials)
import FoundationEssentials
#else
import Foundation
#endif

/// ML-DSA-65 (FIPS 204), backed by swift-crypto's BoringSSL on every platform.
///
/// On platforms where `MLDSA65` is available (Linux, and Apple platforms from
/// macOS 26 / iOS 26), prefer `MLDSA65`. This type exists so that earlier Apple
/// deployment targets can use the same algorithm without their own BoringSSL interop.
/// Keys and signatures are interchangeable with `MLDSA65`.
@available(macOS 10.15, iOS 13, watchOS 6, tvOS 13, macCatalyst 13, visionOS 1.0, *)
public enum _MLDSA65: Sendable {}

@available(macOS 10.15, iOS 13, watchOS 6, tvOS 13, macCatalyst 13, visionOS 1.0, *)
extension _MLDSA65 {
    /// A ML-DSA-65 private key.
    // @unchecked: the backing class is never mutated after init. Every later use passes `&key` to a
    // BoringSSL parameter declared `const`, which Swift treats as a read, so concurrent use is safe.
    public struct PrivateKey: @unchecked Sendable {
        private let backing: BoringSSLMLDSA65PrivateKey

        /// Generate a new random private key.
        public init() throws {
            self.backing = try mappingWrapperErrors { try BoringSSLMLDSA65PrivateKey() }
        }

        /// Rebuild a private key from its 32-byte seed.
        ///
        /// - Parameter seedRepresentation: The seed from which to derive the key.
        ///
        /// - Throws: `CryptoKitError.incorrectKeySize` if the seed is not 32 bytes long.
        public init<D: DataProtocol>(seedRepresentation: D) throws {
            self.backing = try mappingWrapperErrors {
                try BoringSSLMLDSA65PrivateKey(seedRepresentation: seedRepresentation)
            }
        }

        /// Rebuild a private key from its 32-byte seed, optionally checking it against a public key.
        ///
        /// This matches `MLDSA65.PrivateKey.init(seedRepresentation:publicKey:)`.
        ///
        /// - Parameters:
        ///   - seedRepresentation: The seed from which to derive the key.
        ///   - publicKey: If given, the public key the seed is expected to produce.
        ///
        /// - Throws: `CryptoKitError.incorrectKeySize` if the seed is not 32 bytes long, and
        ///   `CryptoKitError.unwrapFailure` if the derived public key differs from `publicKey`.
        public init<D: DataProtocol>(seedRepresentation: D, publicKey: _MLDSA65.PublicKey?) throws {
            try self.init(seedRepresentation: seedRepresentation)
            // Both sides are public values, so this comparison need not be constant-time.
            if let publicKey, publicKey.rawRepresentation != self.publicKey.rawRepresentation {
                throw CryptoKitError.unwrapFailure
            }
        }

        /// The 32-byte seed from which this key was generated.
        public var seedRepresentation: Data {
            self.backing.seed
        }

        /// The public key associated with this private key.
        public var publicKey: PublicKey {
            PublicKey(backing: self.backing.publicKey)
        }

        /// Generate a signature for the given data.
        ///
        /// - Parameter data: The message to sign.
        ///
        /// - Returns: The signature of the message.
        public func signature<D: DataProtocol>(for data: D) throws -> Data {
            let context: Data? = nil
            return try mappingWrapperErrors { try self.backing.signature(for: data, context: context) }
        }

        /// Generate a signature for the given data, bound to a context.
        ///
        /// - Parameters:
        ///   - data: The message to sign.
        ///   - context: The context, at most 255 bytes. Verification must present the same bytes.
        ///
        /// - Returns: The signature of the message.
        public func signature<D: DataProtocol, C: DataProtocol>(for data: D, context: C) throws -> Data {
            try mappingWrapperErrors { try self.backing.signature(for: data, context: context) }
        }
    }

    /// A ML-DSA-65 public key.
    public struct PublicKey: @unchecked Sendable {
        private let backing: BoringSSLMLDSA65PublicKey

        fileprivate init(backing: BoringSSLMLDSA65PublicKey) {
            self.backing = backing
        }

        /// Parse a public key from its standard encoding.
        ///
        /// - Parameter rawRepresentation: The encoded public key.
        ///
        /// - Throws: `CryptoKitError.incorrectKeySize` if the encoding is the wrong size.
        public init<D: DataProtocol>(rawRepresentation: D) throws {
            self.backing = try mappingWrapperErrors {
                try BoringSSLMLDSA65PublicKey(rawRepresentation: rawRepresentation)
            }
        }

        /// The standard encoding of the public key.
        public var rawRepresentation: Data {
            self.backing.rawRepresentation
        }

        /// Verify a signature for the given data.
        ///
        /// - Returns: `true` if the signature is valid, `false` otherwise.
        public func isValidSignature<S: DataProtocol, D: DataProtocol>(_ signature: S, for data: D) -> Bool {
            let context: Data? = nil
            return self.backing.isValidSignature(signature, for: data, context: context)
        }

        /// Verify a signature for the given data under a context.
        ///
        /// - Returns: `true` if the signature is valid, `false` otherwise.
        public func isValidSignature<S: DataProtocol, D: DataProtocol, C: DataProtocol>(
            _ signature: S,
            for data: D,
            context: C
        ) -> Bool {
            self.backing.isValidSignature(signature, for: data, context: context)
        }
    }
}

#if !canImport(Darwin) || canImport(CryptoKit, _version: 324.0.4)
@available(iOS 19.0, macOS 16.0, watchOS 12.0, tvOS 19.0, visionOS 3.0, *)
extension _MLDSA65.PublicKey {
    /// Convert from `MLDSA65.PublicKey`.
    public init(_ key: MLDSA65.PublicKey) throws {
        try self.init(rawRepresentation: key.rawRepresentation)
    }
}

@available(iOS 19.0, macOS 16.0, watchOS 12.0, tvOS 19.0, visionOS 3.0, *)
extension MLDSA65.PublicKey {
    /// Convert from `_MLDSA65.PublicKey`.
    public init(_ key: _MLDSA65.PublicKey) throws {
        try self.init(rawRepresentation: key.rawRepresentation)
    }
}
#endif

/// ML-DSA-87 (FIPS 204), backed by swift-crypto's BoringSSL on every platform.
///
/// On platforms where `MLDSA87` is available (Linux, and Apple platforms from
/// macOS 26 / iOS 26), prefer `MLDSA87`. This type exists so that earlier Apple
/// deployment targets can use the same algorithm without their own BoringSSL interop.
/// Keys and signatures are interchangeable with `MLDSA87`.
@available(macOS 10.15, iOS 13, watchOS 6, tvOS 13, macCatalyst 13, visionOS 1.0, *)
public enum _MLDSA87: Sendable {}

@available(macOS 10.15, iOS 13, watchOS 6, tvOS 13, macCatalyst 13, visionOS 1.0, *)
extension _MLDSA87 {
    /// A ML-DSA-87 private key.
    // @unchecked: the backing class is never mutated after init. Every later use passes `&key` to a
    // BoringSSL parameter declared `const`, which Swift treats as a read, so concurrent use is safe.
    public struct PrivateKey: @unchecked Sendable {
        private let backing: BoringSSLMLDSA87PrivateKey

        /// Generate a new random private key.
        public init() throws {
            self.backing = try mappingWrapperErrors { try BoringSSLMLDSA87PrivateKey() }
        }

        /// Rebuild a private key from its 32-byte seed.
        ///
        /// - Parameter seedRepresentation: The seed from which to derive the key.
        ///
        /// - Throws: `CryptoKitError.incorrectKeySize` if the seed is not 32 bytes long.
        public init<D: DataProtocol>(seedRepresentation: D) throws {
            self.backing = try mappingWrapperErrors {
                try BoringSSLMLDSA87PrivateKey(seedRepresentation: seedRepresentation)
            }
        }

        /// Rebuild a private key from its 32-byte seed, optionally checking it against a public key.
        ///
        /// This matches `MLDSA87.PrivateKey.init(seedRepresentation:publicKey:)`.
        ///
        /// - Parameters:
        ///   - seedRepresentation: The seed from which to derive the key.
        ///   - publicKey: If given, the public key the seed is expected to produce.
        ///
        /// - Throws: `CryptoKitError.incorrectKeySize` if the seed is not 32 bytes long, and
        ///   `CryptoKitError.unwrapFailure` if the derived public key differs from `publicKey`.
        public init<D: DataProtocol>(seedRepresentation: D, publicKey: _MLDSA87.PublicKey?) throws {
            try self.init(seedRepresentation: seedRepresentation)
            // Both sides are public values, so this comparison need not be constant-time.
            if let publicKey, publicKey.rawRepresentation != self.publicKey.rawRepresentation {
                throw CryptoKitError.unwrapFailure
            }
        }

        /// The 32-byte seed from which this key was generated.
        public var seedRepresentation: Data {
            self.backing.seed
        }

        /// The public key associated with this private key.
        public var publicKey: PublicKey {
            PublicKey(backing: self.backing.publicKey)
        }

        /// Generate a signature for the given data.
        ///
        /// - Parameter data: The message to sign.
        ///
        /// - Returns: The signature of the message.
        public func signature<D: DataProtocol>(for data: D) throws -> Data {
            let context: Data? = nil
            return try mappingWrapperErrors { try self.backing.signature(for: data, context: context) }
        }

        /// Generate a signature for the given data, bound to a context.
        ///
        /// - Parameters:
        ///   - data: The message to sign.
        ///   - context: The context, at most 255 bytes. Verification must present the same bytes.
        ///
        /// - Returns: The signature of the message.
        public func signature<D: DataProtocol, C: DataProtocol>(for data: D, context: C) throws -> Data {
            try mappingWrapperErrors { try self.backing.signature(for: data, context: context) }
        }
    }

    /// A ML-DSA-87 public key.
    public struct PublicKey: @unchecked Sendable {
        private let backing: BoringSSLMLDSA87PublicKey

        fileprivate init(backing: BoringSSLMLDSA87PublicKey) {
            self.backing = backing
        }

        /// Parse a public key from its standard encoding.
        ///
        /// - Parameter rawRepresentation: The encoded public key.
        ///
        /// - Throws: `CryptoKitError.incorrectKeySize` if the encoding is the wrong size.
        public init<D: DataProtocol>(rawRepresentation: D) throws {
            self.backing = try mappingWrapperErrors {
                try BoringSSLMLDSA87PublicKey(rawRepresentation: rawRepresentation)
            }
        }

        /// The standard encoding of the public key.
        public var rawRepresentation: Data {
            self.backing.rawRepresentation
        }

        /// Verify a signature for the given data.
        ///
        /// - Returns: `true` if the signature is valid, `false` otherwise.
        public func isValidSignature<S: DataProtocol, D: DataProtocol>(_ signature: S, for data: D) -> Bool {
            let context: Data? = nil
            return self.backing.isValidSignature(signature, for: data, context: context)
        }

        /// Verify a signature for the given data under a context.
        ///
        /// - Returns: `true` if the signature is valid, `false` otherwise.
        public func isValidSignature<S: DataProtocol, D: DataProtocol, C: DataProtocol>(
            _ signature: S,
            for data: D,
            context: C
        ) -> Bool {
            self.backing.isValidSignature(signature, for: data, context: context)
        }
    }
}

#if !canImport(Darwin) || canImport(CryptoKit, _version: 324.0.4)
@available(iOS 19.0, macOS 16.0, watchOS 12.0, tvOS 19.0, visionOS 3.0, *)
extension _MLDSA87.PublicKey {
    /// Convert from `MLDSA87.PublicKey`.
    public init(_ key: MLDSA87.PublicKey) throws {
        try self.init(rawRepresentation: key.rawRepresentation)
    }
}

@available(iOS 19.0, macOS 16.0, watchOS 12.0, tvOS 19.0, visionOS 3.0, *)
extension MLDSA87.PublicKey {
    /// Convert from `_MLDSA87.PublicKey`.
    public init(_ key: _MLDSA87.PublicKey) throws {
        try self.init(rawRepresentation: key.rawRepresentation)
    }
}
#endif
