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

#if canImport(CryptoKit)
@_exported import CryptoKit
#else
import CryptoBoringWrapper

/// Runs `body`, translating any `CryptoBoringWrapperError` into the `CryptoKitError` this module
/// exposes. The switch is exhaustive on purpose: a new `CryptoBoringWrapperError` case fails to compile
/// here rather than escaping to callers as a type they cannot name.
@available(macOS 10.15, iOS 13, watchOS 6, tvOS 13, macCatalyst 13, visionOS 1.0, *)
func mappingWrapperErrors<T>(_ body: () throws -> T) throws -> T {
    do {
        return try body()
    } catch let error as CryptoBoringWrapperError {
        throw CryptoKitError(mapping: error)
    }
}

@available(macOS 10.15, iOS 13, watchOS 6, tvOS 13, macCatalyst 13, visionOS 1.0, *)
extension CryptoKitError {
    init(mapping error: CryptoBoringWrapperError) {
        switch error {
        case .incorrectKeySize:
            self = .incorrectKeySize
        case .incorrectParameterSize:
            self = .incorrectParameterSize
        case .authenticationFailure:
            self = .authenticationFailure
        case .underlyingCoreCryptoError(let errorCode):
            self = .underlyingCoreCryptoError(error: errorCode)
        case .wrapFailure:
            if #available(macOS 12, iOS 15, watchOS 8, tvOS 15, macCatalyst 15, *) {
                self = .wrapFailure
            } else {
                self = .underlyingCoreCryptoError(error: 0)
            }
        case .unwrapFailure:
            if #available(macOS 12, iOS 15, watchOS 8, tvOS 15, macCatalyst 15, *) {
                self = .unwrapFailure
            } else {
                self = .underlyingCoreCryptoError(error: 0)
            }
        case .invalidParameter:
            if #available(macOS 13, iOS 16, watchOS 9, tvOS 16, macCatalyst 16, *) {
                self = .invalidParameter
            } else {
                self = .underlyingCoreCryptoError(error: 0)
            }
        }
    }
}
#endif  // canImport(CryptoKit)
