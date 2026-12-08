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

/// Maps the shared BoringSSL wrapper's errors to `CryptoKitError`, as the rest of CryptoExtras does.
@available(macOS 10.15, iOS 13, watchOS 6, tvOS 13, macCatalyst 13, visionOS 1.0, *)
private func mappingWrapperErrors<T>(_ body: () throws -> T) throws -> T {
    do {
        return try body()
    } catch CryptoBoringWrapperError.incorrectKeySize {
        throw CryptoKitError.incorrectKeySize
    } catch CryptoBoringWrapperError.incorrectParameterSize {
        throw CryptoKitError.incorrectParameterSize
    } catch CryptoBoringWrapperError.underlyingCoreCryptoError(let errorCode) {
        throw CryptoKitError.underlyingCoreCryptoError(error: errorCode)
    }
}
