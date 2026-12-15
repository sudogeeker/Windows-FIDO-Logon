#pragma once

#include "Convert.h"
#include "FidoVerifier.h"

#include <Windows.h>
#include <bcrypt.h>
#ifndef CBOR_STATIC_DEFINE
#define CBOR_STATIC_DEFINE
#endif
#include <cbor.h>
#include <fido.h>
#include <openssl/x509.h>
#include <cstdlib>
#include <iostream>
#include <memory>
#include <stdexcept>
#include <string>
#include <utility>
#include <vector>

#pragma comment(lib, "Bcrypt.lib")

namespace
{
	void Require(bool value, const char* message)
	{
		if (!value) throw std::runtime_error(message);
	}

	std::vector<unsigned char> Sha256(const std::vector<unsigned char>& input)
	{
		BCRYPT_ALG_HANDLE algorithm = nullptr;
		BCRYPT_HASH_HANDLE hash = nullptr;
		DWORD objectSize = 0, returned = 0;
		Require(BCryptOpenAlgorithmProvider(&algorithm, BCRYPT_SHA256_ALGORITHM, nullptr, 0) == 0, "open SHA-256");
		Require(BCryptGetProperty(algorithm, BCRYPT_OBJECT_LENGTH, reinterpret_cast<PUCHAR>(&objectSize), sizeof(objectSize), &returned, 0) == 0, "SHA object size");
		std::vector<unsigned char> object(objectSize), digest(32);
		Require(BCryptCreateHash(algorithm, &hash, object.data(), objectSize, nullptr, 0, 0) == 0, "create SHA hash");
		Require(BCryptHashData(hash, const_cast<PUCHAR>(input.data()), static_cast<ULONG>(input.size()), 0) == 0, "hash data");
		Require(BCryptFinishHash(hash, digest.data(), static_cast<ULONG>(digest.size()), 0) == 0, "finish SHA hash");
		BCryptDestroyHash(hash);
		BCryptCloseAlgorithmProvider(algorithm, 0);
		return digest;
	}

	void Add(cbor_item_t* map, cbor_item_t* key, cbor_item_t* value)
	{
		cbor_pair pair{ key, value };
		const bool added = key && value && cbor_map_add(map, pair);
		if (key) cbor_decref(&key);
		if (value) cbor_decref(&value);
		Require(added, "CBOR map insertion");
	}

	std::vector<unsigned char> Serialize(cbor_item_t* item)
	{
		unsigned char* bytes = nullptr;
		size_t capacity = 0;
		const size_t length = cbor_serialize_alloc(item, &bytes, &capacity);
		Require(bytes && length > 0, "CBOR serialization");
		std::vector<unsigned char> result(bytes, bytes + length);
		free(bytes);
		return result;
	}

	struct TestKey
	{
		BCRYPT_ALG_HANDLE algorithm = nullptr;
		BCRYPT_KEY_HANDLE key = nullptr;
		std::vector<unsigned char> coordinateX;
		std::vector<unsigned char> coordinateY;

		TestKey()
		{
			Require(BCryptOpenAlgorithmProvider(&algorithm, BCRYPT_ECDSA_P256_ALGORITHM, nullptr, 0) == 0, "open ECDSA");
			Require(BCryptGenerateKeyPair(algorithm, &key, 256, 0) == 0, "generate ECDSA key");
			Require(BCryptFinalizeKeyPair(key, 0) == 0, "finalize ECDSA key");
			DWORD size = 0, returned = 0;
			Require(BCryptExportKey(key, nullptr, BCRYPT_ECCPUBLIC_BLOB, nullptr, 0, &size, 0) == 0, "ECDSA public size");
			std::vector<unsigned char> blob(size);
			Require(BCryptExportKey(key, nullptr, BCRYPT_ECCPUBLIC_BLOB, blob.data(), size, &returned, 0) == 0, "ECDSA public export");
			const auto header = reinterpret_cast<const BCRYPT_ECCKEY_BLOB*>(blob.data());
			Require(header->cbKey == 32, "unexpected P-256 coordinate size");
			coordinateX.assign(blob.begin() + sizeof(BCRYPT_ECCKEY_BLOB), blob.begin() + sizeof(BCRYPT_ECCKEY_BLOB) + 32);
			coordinateY.assign(blob.begin() + sizeof(BCRYPT_ECCKEY_BLOB) + 32, blob.end());
		}

		~TestKey()
		{
			if (key) BCryptDestroyKey(key);
			if (algorithm) BCryptCloseAlgorithmProvider(algorithm, 0);
		}

		std::vector<unsigned char> Sign(const std::vector<unsigned char>& digest) const
		{
			DWORD returned = 0;
			std::vector<unsigned char> raw(64);
			Require(BCryptSignHash(key, nullptr, const_cast<PUCHAR>(digest.data()), static_cast<ULONG>(digest.size()),
				raw.data(), static_cast<ULONG>(raw.size()), &returned, 0) == 0, "ECDSA signature");
			Require(returned == raw.size(), "unexpected ECDSA signature size");
			auto integer = [](const unsigned char* value)
			{
				size_t first = 0;
				while (first < 31 && value[first] == 0) ++first;
				std::vector<unsigned char> encoded;
				encoded.push_back(0x02);
				const bool prefix = (value[first] & 0x80) != 0;
				encoded.push_back(static_cast<unsigned char>(32 - first + (prefix ? 1 : 0)));
				if (prefix) encoded.push_back(0);
				encoded.insert(encoded.end(), value + first, value + 32);
				return encoded;
			};
			const auto firstInteger = integer(raw.data());
			const auto secondInteger = integer(raw.data() + 32);
			std::vector<unsigned char> der{ 0x30, static_cast<unsigned char>(firstInteger.size() + secondInteger.size()) };
			der.insert(der.end(), firstInteger.begin(), firstInteger.end());
			der.insert(der.end(), secondInteger.begin(), secondInteger.end());
			return der;
		}
	};

	std::vector<unsigned char> CoseKey(const TestKey& key)
	{
		cbor_item_t* map = cbor_new_definite_map(5);
		Add(map, cbor_build_uint8(1), cbor_build_uint8(2));
		Add(map, cbor_build_uint8(3), cbor_build_negint8(6));
		Add(map, cbor_build_negint8(0), cbor_build_uint8(1));
		Add(map, cbor_build_negint8(1), cbor_build_bytestring(key.coordinateX.data(), key.coordinateX.size()));
		Add(map, cbor_build_negint8(2), cbor_build_bytestring(key.coordinateY.data(), key.coordinateY.size()));
		auto result = Serialize(map);
		cbor_decref(&map);
		return result;
	}

	std::string ClientData(const char* type, const std::string& challenge, const std::string& origin)
	{
		return std::string("{\"type\":\"") + type + "\",\"challenge\":\"" + challenge +
			"\",\"origin\":\"" + origin + "\",\"crossOrigin\":false}";
	}

	std::vector<unsigned char> AuthenticatorHeader(const std::string& rpId, unsigned char flags, uint32_t count)
	{
		const std::vector<unsigned char> rpBytes(rpId.begin(), rpId.end());
		auto result = Sha256(rpBytes);
		result.push_back(flags);
		result.push_back(static_cast<unsigned char>(count >> 24));
		result.push_back(static_cast<unsigned char>(count >> 16));
		result.push_back(static_cast<unsigned char>(count >> 8));
		result.push_back(static_cast<unsigned char>(count));
		return result;
	}

	enum class Attestation { None, Self, Certificate };

	std::vector<unsigned char> SignWithCertificate(std::vector<unsigned char>& der, const std::vector<unsigned char>& data)
	{
		std::unique_ptr<EVP_PKEY, decltype(&EVP_PKEY_free)> signer(
			EVP_PKEY_Q_keygen(nullptr, nullptr, "EC", "P-256"), EVP_PKEY_free);
		std::unique_ptr<X509, decltype(&X509_free)> certificate(X509_new(), X509_free);
		Require(signer && certificate && X509_set_pubkey(certificate.get(), signer.get()) &&
			ASN1_INTEGER_set(X509_get_serialNumber(certificate.get()), 1) &&
			X509_gmtime_adj(X509_getm_notBefore(certificate.get()), 0) &&
			X509_gmtime_adj(X509_getm_notAfter(certificate.get()), 3600) &&
			X509_sign(certificate.get(), signer.get(), EVP_sha256()) > 0, "test certificate creation");
		const int length = i2d_X509(certificate.get(), nullptr);
		Require(length > 0, "test certificate length");
		der.resize(static_cast<size_t>(length));
		auto cursor = der.data();
		Require(i2d_X509(certificate.get(), &cursor) == length, "test certificate encoding");
		std::unique_ptr<EVP_MD_CTX, decltype(&EVP_MD_CTX_free)> context(EVP_MD_CTX_new(), EVP_MD_CTX_free);
		size_t size = 0;
		Require(context && EVP_DigestSignInit(context.get(), nullptr, EVP_sha256(), nullptr, signer.get()) == 1 &&
			EVP_DigestSign(context.get(), nullptr, &size, data.data(), data.size()) == 1, "attestation signature size");
		std::vector<unsigned char> signature(size);
		Require(EVP_DigestSign(context.get(), signature.data(), &size, data.data(), data.size()) == 1, "attestation signing");
		signature.resize(size);
		return signature;
	}

	struct Fixture
	{
		std::string rpId = "wfl-00112233445566778899aabbccddeeff.login.local";
		std::string origin = "https://" + rpId;
		std::string registrationChallenge = "registration-challenge";
		std::string assertionChallenge = "assertion-challenge";
		std::vector<unsigned char> credentialId{ 1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16 };
		TestKey key;

		std::vector<unsigned char> RegistrationData(unsigned char flags = 0x45) const
		{
			auto authData = AuthenticatorHeader(rpId, flags, 0);
			authData.insert(authData.end(), 16, 0x2a);
			authData.push_back(static_cast<unsigned char>(credentialId.size() >> 8));
			authData.push_back(static_cast<unsigned char>(credentialId.size()));
			authData.insert(authData.end(), credentialId.begin(), credentialId.end());
			const auto cose = CoseKey(key);
			authData.insert(authData.end(), cose.begin(), cose.end());
			return authData;
		}

		std::string AttestationObject(unsigned char flags = 0x45, Attestation format = Attestation::None, bool corrupt = false) const
		{
			const auto authData = RegistrationData(flags);
			cbor_item_t* root = cbor_new_definite_map(3);
			const bool packed = format != Attestation::None;
			auto statement = cbor_new_definite_map(format == Attestation::Certificate ? 3 : (packed ? 2 : 0));
			if (packed)
			{
				const auto client = ClientData("webauthn.create", registrationChallenge, origin);
				const auto digest = Sha256({ client.begin(), client.end() });
				auto signedData = authData;
				signedData.insert(signedData.end(), digest.begin(), digest.end());
				Add(statement, cbor_build_string("alg"), cbor_build_negint8(6));
				std::vector<unsigned char> der;
				auto signature = format == Attestation::Certificate ? SignWithCertificate(der, signedData) : key.Sign(Sha256(signedData));
				if (corrupt) signature.back() ^= 1;
				Add(statement, cbor_build_string("sig"), cbor_build_bytestring(signature.data(), signature.size()));
				if (!der.empty())
				{
					auto chain = cbor_new_definite_array(1);
					auto leaf = cbor_build_bytestring(der.data(), der.size());
					Require(chain && leaf && cbor_array_push(chain, leaf), "test certificate chain");
					cbor_decref(&leaf);
					Add(statement, cbor_build_string("x5c"), chain);
				}
			}
			Add(root, cbor_build_string("fmt"), cbor_build_string(packed ? "packed" : "none"));
			Add(root, cbor_build_string("attStmt"), statement);
			Add(root, cbor_build_string("authData"), cbor_build_bytestring(authData.data(), authData.size()));
			const auto bytes = Serialize(root);
			cbor_decref(&root);
			return Convert::Base64URLEncode(bytes);
		}

		FIDOSignResponse Assertion(unsigned char flags = 0x05, uint32_t count = 1, std::string client = {}) const
		{
			if (client.empty()) client = ClientData("webauthn.get", assertionChallenge, origin);
			std::vector<unsigned char> clientBytes(client.begin(), client.end());
			auto authData = AuthenticatorHeader(rpId, flags, count);
			auto signedData = authData;
			const auto clientHash = Sha256(clientBytes);
			signedData.insert(signedData.end(), clientHash.begin(), clientHash.end());
			const auto signature = key.Sign(Sha256(signedData));
			FIDOSignResponse response;
			response.clientdata = Convert::Base64URLEncode(clientBytes);
			FIDOAssertionData item;
			item.credentialid = Convert::Base64URLEncode(credentialId);
			item.authenticatordata = Convert::Base64URLEncode(authData);
			item.signaturedata = Convert::Base64URLEncode(signature);
			response.assertions.push_back(std::move(item));
			return response;
		}
	};
}
