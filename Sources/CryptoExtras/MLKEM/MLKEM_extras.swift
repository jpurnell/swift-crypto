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

/// ML-KEM-768 (FIPS 203), backed by swift-crypto's BoringSSL on every platform.
///
/// On platforms where `MLKEM768` is available (Linux, and Apple platforms from
/// macOS 26 / iOS 26), prefer `MLKEM768`. This type exists so that earlier Apple
/// deployment targets can use the same algorithm without their own BoringSSL interop.
/// Keys and encapsulations are interchangeable with `MLKEM768`.
@available(macOS 14.0, iOS 17.0, watchOS 10.0, tvOS 17.0, macCatalyst 17.0, visionOS 1.0, *)
public enum _MLKEM768: Sendable {}

@available(macOS 14.0, iOS 17.0, watchOS 10.0, tvOS 17.0, macCatalyst 17.0, visionOS 1.0, *)
extension _MLKEM768 {
    /// A ML-KEM-768 public key.
    public struct PublicKey: KEMPublicKey, @unchecked Sendable {
        private let backing: BoringSSLMLKEM768PublicKey

        fileprivate init(backing: BoringSSLMLKEM768PublicKey) {
            self.backing = backing
        }

        /// Parse a public key from its standard encoding.
        ///
        /// - Parameter rawRepresentation: The encoded public key.
        ///
        /// - Throws: `CryptoKitError.incorrectKeySize` if the encoding is the wrong size.
        public init<D: DataProtocol>(rawRepresentation: D) throws {
            self.backing = try mappingWrapperErrors {
                try BoringSSLMLKEM768PublicKey(rawRepresentation: rawRepresentation)
            }
        }

        /// The standard encoding of the public key.
        public var rawRepresentation: Data {
            self.backing.rawRepresentation
        }

        /// Encapsulate a shared secret.
        ///
        /// - Returns: The shared secret and its encapsulated version.
        public func encapsulate() throws -> KEM.EncapsulationResult {
            self.backing.encapsulate { sharedSecret, encapsulated in
                KEM.EncapsulationResult(
                    sharedSecret: SymmetricKey(data: sharedSecret),
                    encapsulated: Data(encapsulated)
                )
            }
        }
    }

    /// A ML-KEM-768 private key.
    // @unchecked: the backing class is never mutated after init. Every later use passes `&key` to a
    // BoringSSL parameter declared `const`, which Swift treats as a read, so concurrent use is safe.
    public struct PrivateKey: KEMPrivateKey, @unchecked Sendable {
        private let backing: BoringSSLMLKEM768PrivateKey

        /// Generate a new random private key.
        public init() throws {
            self.backing = BoringSSLMLKEM768PrivateKey()
        }

        /// Generate a new random private key.
        ///
        /// - Returns: The generated private key.
        public static func generate() throws -> _MLKEM768.PrivateKey {
            try .init()
        }

        /// Rebuild a private key from its 64-byte seed.
        ///
        /// - Parameter seedRepresentation: The seed from which to derive the key.
        ///
        /// - Throws: `CryptoKitError.incorrectKeySize` if the seed is not 64 bytes long.
        public init<D: DataProtocol>(seedRepresentation: D) throws {
            self.backing = try mappingWrapperErrors {
                try BoringSSLMLKEM768PrivateKey(seedRepresentation: seedRepresentation)
            }
        }

        /// Rebuild a private key from its 64-byte seed, optionally checking it against a public key.
        ///
        /// This matches `MLKEM768.PrivateKey.init(seedRepresentation:publicKey:)`, except for
        /// the error on a mismatch: `KEM.Errors` is not available on the earlier Apple platforms this
        /// type is for.
        ///
        /// - Parameters:
        ///   - seedRepresentation: The seed from which to derive the key.
        ///   - publicKey: If given, the public key the seed is expected to produce.
        ///
        /// - Throws: `CryptoKitError.incorrectKeySize` if the seed is not 64 bytes long, and
        ///   `CryptoKitError.unwrapFailure` if the derived public key differs from `publicKey`.
        public init<D: DataProtocol>(seedRepresentation: D, publicKey: _MLKEM768.PublicKey?) throws {
            try self.init(seedRepresentation: seedRepresentation)
            // Both sides are public values, so this comparison need not be constant-time.
            if let publicKey, publicKey.rawRepresentation != self.publicKey.rawRepresentation {
                throw CryptoKitError.unwrapFailure
            }
        }

        /// The 64-byte seed from which this key was generated.
        public var seedRepresentation: Data {
            self.backing.seed
        }

        /// The public key associated with this private key.
        public var publicKey: PublicKey {
            PublicKey(backing: self.backing.publicKey)
        }

        /// Decapsulate a shared secret and create a symmetric key.
        ///
        /// - Parameter encapsulated: The encapsulated shared secret.
        ///
        /// - Throws: `CryptoKitError.incorrectParameterSize` if the encapsulated shared secret is the wrong length.
        ///
        /// - Returns: The symmetric key.
        public func decapsulate<D: DataProtocol>(_ encapsulated: D) throws -> SymmetricKey {
            // SymmetricKey(unsafeUninitializedCapacity:) is internal to Crypto, so zero the buffer by hand
            // once the key has been copied out, as PBKDF2 and scrypt do.
            var sharedSecret = Data(count: BoringSSLMLKEM.sharedSecretByteCount)
            defer { sharedSecret.withUnsafeMutableBytes { $0.zeroize() } }
            try mappingWrapperErrors {
                try sharedSecret.withUnsafeMutableBytes { buffer in
                    try self.backing.decapsulate(encapsulated, into: buffer)
                }
            }
            return SymmetricKey(data: sharedSecret)
        }
    }
}

#if !canImport(Darwin) || canImport(CryptoKit, _version: 324.0.4)
@available(iOS 19.0, macOS 16.0, watchOS 12.0, tvOS 19.0, visionOS 3.0, *)
extension _MLKEM768.PublicKey {
    /// Convert from `MLKEM768.PublicKey`.
    public init(_ key: MLKEM768.PublicKey) throws {
        try self.init(rawRepresentation: key.rawRepresentation)
    }
}

@available(iOS 19.0, macOS 16.0, watchOS 12.0, tvOS 19.0, visionOS 3.0, *)
extension MLKEM768.PublicKey {
    /// Convert from `_MLKEM768.PublicKey`.
    public init(_ key: _MLKEM768.PublicKey) throws {
        try self.init(rawRepresentation: key.rawRepresentation)
    }
}
#endif

/// ML-KEM-1024 (FIPS 203), backed by swift-crypto's BoringSSL on every platform.
///
/// On platforms where `MLKEM1024` is available (Linux, and Apple platforms from
/// macOS 26 / iOS 26), prefer `MLKEM1024`. This type exists so that earlier Apple
/// deployment targets can use the same algorithm without their own BoringSSL interop.
/// Keys and encapsulations are interchangeable with `MLKEM1024`.
@available(macOS 14.0, iOS 17.0, watchOS 10.0, tvOS 17.0, macCatalyst 17.0, visionOS 1.0, *)
public enum _MLKEM1024: Sendable {}

@available(macOS 14.0, iOS 17.0, watchOS 10.0, tvOS 17.0, macCatalyst 17.0, visionOS 1.0, *)
extension _MLKEM1024 {
    /// A ML-KEM-1024 public key.
    public struct PublicKey: KEMPublicKey, @unchecked Sendable {
        private let backing: BoringSSLMLKEM1024PublicKey

        fileprivate init(backing: BoringSSLMLKEM1024PublicKey) {
            self.backing = backing
        }

        /// Parse a public key from its standard encoding.
        ///
        /// - Parameter rawRepresentation: The encoded public key.
        ///
        /// - Throws: `CryptoKitError.incorrectKeySize` if the encoding is the wrong size.
        public init<D: DataProtocol>(rawRepresentation: D) throws {
            self.backing = try mappingWrapperErrors {
                try BoringSSLMLKEM1024PublicKey(rawRepresentation: rawRepresentation)
            }
        }

        /// The standard encoding of the public key.
        public var rawRepresentation: Data {
            self.backing.rawRepresentation
        }

        /// Encapsulate a shared secret.
        ///
        /// - Returns: The shared secret and its encapsulated version.
        public func encapsulate() throws -> KEM.EncapsulationResult {
            self.backing.encapsulate { sharedSecret, encapsulated in
                KEM.EncapsulationResult(
                    sharedSecret: SymmetricKey(data: sharedSecret),
                    encapsulated: Data(encapsulated)
                )
            }
        }
    }

    /// A ML-KEM-1024 private key.
    // @unchecked: the backing class is never mutated after init. Every later use passes `&key` to a
    // BoringSSL parameter declared `const`, which Swift treats as a read, so concurrent use is safe.
    public struct PrivateKey: KEMPrivateKey, @unchecked Sendable {
        private let backing: BoringSSLMLKEM1024PrivateKey

        /// Generate a new random private key.
        public init() throws {
            self.backing = BoringSSLMLKEM1024PrivateKey()
        }

        /// Generate a new random private key.
        ///
        /// - Returns: The generated private key.
        public static func generate() throws -> _MLKEM1024.PrivateKey {
            try .init()
        }

        /// Rebuild a private key from its 64-byte seed.
        ///
        /// - Parameter seedRepresentation: The seed from which to derive the key.
        ///
        /// - Throws: `CryptoKitError.incorrectKeySize` if the seed is not 64 bytes long.
        public init<D: DataProtocol>(seedRepresentation: D) throws {
            self.backing = try mappingWrapperErrors {
                try BoringSSLMLKEM1024PrivateKey(seedRepresentation: seedRepresentation)
            }
        }

        /// Rebuild a private key from its 64-byte seed, optionally checking it against a public key.
        ///
        /// This matches `MLKEM1024.PrivateKey.init(seedRepresentation:publicKey:)`, except for
        /// the error on a mismatch: `KEM.Errors` is not available on the earlier Apple platforms this
        /// type is for.
        ///
        /// - Parameters:
        ///   - seedRepresentation: The seed from which to derive the key.
        ///   - publicKey: If given, the public key the seed is expected to produce.
        ///
        /// - Throws: `CryptoKitError.incorrectKeySize` if the seed is not 64 bytes long, and
        ///   `CryptoKitError.unwrapFailure` if the derived public key differs from `publicKey`.
        public init<D: DataProtocol>(seedRepresentation: D, publicKey: _MLKEM1024.PublicKey?) throws {
            try self.init(seedRepresentation: seedRepresentation)
            // Both sides are public values, so this comparison need not be constant-time.
            if let publicKey, publicKey.rawRepresentation != self.publicKey.rawRepresentation {
                throw CryptoKitError.unwrapFailure
            }
        }

        /// The 64-byte seed from which this key was generated.
        public var seedRepresentation: Data {
            self.backing.seed
        }

        /// The public key associated with this private key.
        public var publicKey: PublicKey {
            PublicKey(backing: self.backing.publicKey)
        }

        /// Decapsulate a shared secret and create a symmetric key.
        ///
        /// - Parameter encapsulated: The encapsulated shared secret.
        ///
        /// - Throws: `CryptoKitError.incorrectParameterSize` if the encapsulated shared secret is the wrong length.
        ///
        /// - Returns: The symmetric key.
        public func decapsulate<D: DataProtocol>(_ encapsulated: D) throws -> SymmetricKey {
            // SymmetricKey(unsafeUninitializedCapacity:) is internal to Crypto, so zero the buffer by hand
            // once the key has been copied out, as PBKDF2 and scrypt do.
            var sharedSecret = Data(count: BoringSSLMLKEM.sharedSecretByteCount)
            defer { sharedSecret.withUnsafeMutableBytes { $0.zeroize() } }
            try mappingWrapperErrors {
                try sharedSecret.withUnsafeMutableBytes { buffer in
                    try self.backing.decapsulate(encapsulated, into: buffer)
                }
            }
            return SymmetricKey(data: sharedSecret)
        }
    }
}

#if !canImport(Darwin) || canImport(CryptoKit, _version: 324.0.4)
@available(iOS 19.0, macOS 16.0, watchOS 12.0, tvOS 19.0, visionOS 3.0, *)
extension _MLKEM1024.PublicKey {
    /// Convert from `MLKEM1024.PublicKey`.
    public init(_ key: MLKEM1024.PublicKey) throws {
        try self.init(rawRepresentation: key.rawRepresentation)
    }
}

@available(iOS 19.0, macOS 16.0, watchOS 12.0, tvOS 19.0, visionOS 3.0, *)
extension MLKEM1024.PublicKey {
    /// Convert from `_MLKEM1024.PublicKey`.
    public init(_ key: _MLKEM1024.PublicKey) throws {
        try self.init(rawRepresentation: key.rawRepresentation)
    }
}
#endif
