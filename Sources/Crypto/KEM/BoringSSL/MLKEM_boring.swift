//===----------------------------------------------------------------------===//
//
// This source file is part of the SwiftCrypto open source project
//
// Copyright (c) 2024-2025 Apple Inc. and the SwiftCrypto project authors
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
extension MLKEM768 {
    /// A ML-KEM-768 private key.
    struct InternalPrivateKey: @unchecked Sendable, KEMPrivateKey {
        private var backing: BoringSSLMLKEM768PrivateKey

        /// Initialize a ML-KEM-768 private key from a random seed.
        init() {
            self.backing = BoringSSLMLKEM768PrivateKey()
        }

        /// Generate a ML-KEM-768 private key from a random seed.
        ///
        /// - Returns: The generated private key.
        static func generate() -> MLKEM768.InternalPrivateKey {
            .init()
        }

        /// Initialize a ML-KEM-768 private key from a seed.
        ///
        /// - Parameter seedRepresentation: The seed to use to generate the private key.
        ///
        /// - Throws: `CryptoKitError.incorrectKeySize` if the seed is not 64 bytes long.
        init(seedRepresentation: some DataProtocol) throws {
            self.backing = try mappingWrapperErrors {
                try BoringSSLMLKEM768PrivateKey(seedRepresentation: seedRepresentation)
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

        /// Decapsulate a shared secret and create a symmetric key.
        ///
        /// - Parameter encapsulated: The encapsulated shared secret.
        ///
        /// - Throws: `CryptoKitError.incorrectParameterSize` if the encapsulated shared secret is the wrong length.
        ///
        /// - Returns: The symmetric key.
        func decapsulate(_ encapsulated: some DataProtocol) throws -> SymmetricKey {
            try mappingWrapperErrors {
                try SymmetricKey(unsafeUninitializedCapacity: MLKEM.sharedSecretByteCount) {
                    symmetricKeyDataPtr,
                    count in
                    try self.backing.decapsulate(encapsulated, into: symmetricKeyDataPtr)
                    count = MLKEM.sharedSecretByteCount
                }
            }
        }
    }
}

@available(macOS 10.15, iOS 13, watchOS 6, tvOS 13, macCatalyst 13, visionOS 1.0, *)
extension MLKEM768 {
    /// A ML-KEM-768 public key.
    struct InternalPublicKey: @unchecked Sendable, KEMPublicKey {
        private var backing: BoringSSLMLKEM768PublicKey

        fileprivate init(backing: BoringSSLMLKEM768PublicKey) {
            self.backing = backing
        }

        /// Initialize a ML-KEM-768 public key from a raw representation.
        ///
        /// - Parameter rawRepresentation: The public key bytes.
        ///
        /// - Throws: `CryptoKitError.incorrectKeySize` if the raw representation is not the correct size.
        init(rawRepresentation: some DataProtocol) throws {
            self.backing = try mappingWrapperErrors {
                try BoringSSLMLKEM768PublicKey(rawRepresentation: rawRepresentation)
            }
        }

        /// The raw binary representation of the public key.
        var rawRepresentation: Data {
            self.backing.rawRepresentation
        }

        /// Encapsulate a shared secret.
        ///
        /// - Returns: The shared secret and its encapsulated version.
        func encapsulate() -> KEM.EncapsulationResult {
            self.backing.encapsulate { sharedSecret, encapsulated in
                KEM.EncapsulationResult(
                    sharedSecret: SymmetricKey(data: sharedSecret),
                    encapsulated: Data(encapsulated)
                )
            }
        }

        /// The size of the public key in bytes.
        static let byteCount = BoringSSLMLKEM768PublicKey.byteCount
    }
}

@available(macOS 10.15, iOS 13, watchOS 6, tvOS 13, macCatalyst 13, visionOS 1.0, *)
extension MLKEM1024 {
    /// A ML-KEM-1024 private key.
    struct InternalPrivateKey: @unchecked Sendable, KEMPrivateKey {
        private var backing: BoringSSLMLKEM1024PrivateKey

        /// Initialize a ML-KEM-1024 private key from a random seed.
        init() {
            self.backing = BoringSSLMLKEM1024PrivateKey()
        }

        /// Generate a ML-KEM-1024 private key from a random seed.
        ///
        /// - Returns: The generated private key.
        static func generate() -> MLKEM1024.InternalPrivateKey {
            .init()
        }

        /// Initialize a ML-KEM-1024 private key from a seed.
        ///
        /// - Parameter seedRepresentation: The seed to use to generate the private key.
        ///
        /// - Throws: `CryptoKitError.incorrectKeySize` if the seed is not 64 bytes long.
        init(seedRepresentation: some DataProtocol) throws {
            self.backing = try mappingWrapperErrors {
                try BoringSSLMLKEM1024PrivateKey(seedRepresentation: seedRepresentation)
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

        /// Decapsulate a shared secret and create a symmetric key.
        ///
        /// - Parameter encapsulated: The encapsulated shared secret.
        ///
        /// - Throws: `CryptoKitError.incorrectParameterSize` if the encapsulated shared secret is the wrong length.
        ///
        /// - Returns: The symmetric key.
        func decapsulate(_ encapsulated: some DataProtocol) throws -> SymmetricKey {
            try mappingWrapperErrors {
                try SymmetricKey(unsafeUninitializedCapacity: MLKEM.sharedSecretByteCount) {
                    symmetricKeyDataPtr,
                    count in
                    try self.backing.decapsulate(encapsulated, into: symmetricKeyDataPtr)
                    count = MLKEM.sharedSecretByteCount
                }
            }
        }
    }
}

@available(macOS 10.15, iOS 13, watchOS 6, tvOS 13, macCatalyst 13, visionOS 1.0, *)
extension MLKEM1024 {
    /// A ML-KEM-1024 public key.
    struct InternalPublicKey: @unchecked Sendable, KEMPublicKey {
        private var backing: BoringSSLMLKEM1024PublicKey

        fileprivate init(backing: BoringSSLMLKEM1024PublicKey) {
            self.backing = backing
        }

        /// Initialize a ML-KEM-1024 public key from a raw representation.
        ///
        /// - Parameter rawRepresentation: The public key bytes.
        ///
        /// - Throws: `CryptoKitError.incorrectKeySize` if the raw representation is not the correct size.
        init(rawRepresentation: some DataProtocol) throws {
            self.backing = try mappingWrapperErrors {
                try BoringSSLMLKEM1024PublicKey(rawRepresentation: rawRepresentation)
            }
        }

        /// The raw binary representation of the public key.
        var rawRepresentation: Data {
            self.backing.rawRepresentation
        }

        /// Encapsulate a shared secret.
        ///
        /// - Returns: The shared secret and its encapsulated version.
        func encapsulate() -> KEM.EncapsulationResult {
            self.backing.encapsulate { sharedSecret, encapsulated in
                KEM.EncapsulationResult(
                    sharedSecret: SymmetricKey(data: sharedSecret),
                    encapsulated: Data(encapsulated)
                )
            }
        }

        /// The size of the public key in bytes.
        static let byteCount = BoringSSLMLKEM1024PublicKey.byteCount
    }
}

enum MLKEM {
    /// The size of the seed in bytes.
    static let seedByteCount = BoringSSLMLKEM.seedByteCount

    // The size of the shared secret in bytes.
    static let sharedSecretByteCount = BoringSSLMLKEM.sharedSecretByteCount
}

/// Maps the shared BoringSSL wrapper's errors to the `CryptoKitError` values this file threw before
/// the ML-KEM interop moved to `CryptoBoringWrapper`.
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

#endif  // canImport(CryptoKit)
