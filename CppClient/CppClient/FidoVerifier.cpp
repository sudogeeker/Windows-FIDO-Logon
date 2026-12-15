#include "FidoVerifier.h"

#include "Convert.h"

#include <Windows.h>
#include <bcrypt.h>
#include <cbor.h>
#include <fido.h>
#include <fido/es256.h>
#include <nlohmann/json.hpp>
#include <algorithm>
#include <iterator>
#include <memory>
#include <set>
#include <vector>

#pragma comment(lib, "Bcrypt.lib")

using json = nlohmann::json;

namespace
{
	constexpr BYTE kUserPresent = 0x01;
	constexpr BYTE kUserVerified = 0x04;
	constexpr BYTE kAttestedCredentialData = 0x40;

	struct CborDeleter
	{
		void operator()(cbor_item_t* item) const { cbor_decref(&item); }
	};
	using CborPtr = std::unique_ptr<cbor_item_t, CborDeleter>;

	bool Sha256(const BYTE* data, size_t size, BYTE output[32])
	{
		BCRYPT_ALG_HANDLE algorithm = nullptr;
		BCRYPT_HASH_HANDLE hash = nullptr;
		DWORD objectSize = 0, bytes = 0;
		std::vector<BYTE> object;
		bool ok = false;
		if (BCryptOpenAlgorithmProvider(&algorithm, BCRYPT_SHA256_ALGORITHM, nullptr, 0) != 0) goto Cleanup;
		if (BCryptGetProperty(algorithm, BCRYPT_OBJECT_LENGTH, reinterpret_cast<PUCHAR>(&objectSize), sizeof(objectSize), &bytes, 0) != 0) goto Cleanup;
		object.resize(objectSize);
		if (BCryptCreateHash(algorithm, &hash, object.data(), objectSize, nullptr, 0, 0) != 0) goto Cleanup;
		if (BCryptHashData(hash, const_cast<PUCHAR>(data), static_cast<ULONG>(size), 0) != 0) goto Cleanup;
		if (BCryptFinishHash(hash, output, 32, 0) != 0) goto Cleanup;
		ok = true;
	Cleanup:
		if (hash) BCryptDestroyHash(hash);
		if (algorithm) BCryptCloseAlgorithmProvider(algorithm, 0);
		return ok;
	}

	bool VerifyClientData(
		const std::vector<unsigned char>& clientData,
		const std::string& expectedType,
		const std::string& expectedChallenge,
		const std::string& expectedOrigin,
		std::string& error)
	{
		try
		{
			if (clientData.size() > 4096) { error = "client data is too large"; return false; }
			std::set<std::string> fields;
			const json value = json::parse(clientData.begin(), clientData.end(),
				[&](int depth, json::parse_event_t event, json& field) {
					if (depth > 4 || (depth == 1 && event == json::parse_event_t::key &&
						!fields.insert(field.get<std::string>()).second)) throw std::invalid_argument("invalid client data");
					return true;
				});
			if (value.value("type", "") != expectedType) { error = "client data type mismatch"; return false; }
			if (value.value("challenge", "") != expectedChallenge) { error = "challenge mismatch"; return false; }
			if (value.value("origin", "") != expectedOrigin) { error = "origin mismatch"; return false; }
			if (value.value("crossOrigin", false) || value.contains("topOrigin")) { error = "cross-origin ceremony rejected"; return false; }
			return true;
		}
		catch (...)
		{
			error = "invalid client data JSON";
			return false;
		}
	}

	bool VerifyAuthenticatorData(
		const std::vector<unsigned char>& authData,
		const std::string& rpId,
		uint32_t& signCount,
		std::string& error)
	{
		if (authData.size() < 37) { error = "authenticator data is too short"; return false; }
		BYTE expectedRpHash[32]{};
		if (!Sha256(reinterpret_cast<const BYTE*>(rpId.data()), rpId.size(), expectedRpHash)) { error = "unable to hash RP ID"; return false; }
		if (!std::equal(std::begin(expectedRpHash), std::end(expectedRpHash), authData.begin())) { error = "RP ID hash mismatch"; return false; }
		const BYTE flags = authData[32];
		if ((flags & kUserPresent) == 0) { error = "user presence flag missing"; return false; }
		if ((flags & kUserVerified) == 0) { error = "user verification flag missing"; return false; }
		if (flags & 0x18) { error = "backup-eligible or synchronized credential rejected"; return false; }
		signCount = (static_cast<uint32_t>(authData[33]) << 24) |
			(static_cast<uint32_t>(authData[34]) << 16) |
			(static_cast<uint32_t>(authData[35]) << 8) |
			static_cast<uint32_t>(authData[36]);
		return true;
	}

	bool CoseEs256Coordinates(const std::vector<unsigned char>& cose, std::vector<unsigned char>& coordinates)
	{
		coordinates.clear();
		cbor_load_result load{};
		CborPtr map(cbor_load(cose.data(), cose.size(), &load));
		if (!map || !cbor_isa_map(map.get()) || load.read != cose.size() || cbor_map_size(map.get()) > 32) return false;
		std::set<int> seen;
		const BYTE* horizontal = nullptr;
		const BYTE* vertical = nullptr;
		const auto pairs = cbor_map_handle(map.get());
		const auto count = cbor_map_size(map.get());
		for (size_t index = 0; index < count; ++index)
		{
			const auto& pair = pairs[index];
			if ((!cbor_isa_uint(pair.key) && !cbor_isa_negint(pair.key)) || cbor_get_int(pair.key) > INT_MAX) return false;
			const int number = static_cast<int>(cbor_get_int(pair.key));
			const int key = cbor_isa_uint(pair.key) ? number : -1 - number;
			if (!seen.insert(key).second) return false;
			if (key == 1 && (!cbor_isa_uint(pair.value) || cbor_get_int(pair.value) != 2)) return false;
			if (key == 3 && (!cbor_isa_negint(pair.value) || cbor_get_int(pair.value) != -1 - COSE_ES256)) return false;
			if (key == -1 && (!cbor_isa_uint(pair.value) || cbor_get_int(pair.value) != 1)) return false;
			if (key == -2 || key == -3)
			{
				if (!cbor_isa_bytestring(pair.value) || !cbor_bytestring_is_definite(pair.value) ||
					cbor_bytestring_length(pair.value) != 32) return false;
				(key == -2 ? horizontal : vertical) = cbor_bytestring_handle(pair.value);
			}
		}
		if (!seen.count(1) || !seen.count(3) || !seen.count(-1) || !horizontal || !vertical) return false;
		coordinates.reserve(64);
		coordinates.insert(coordinates.end(), horizontal, horizontal + 32);
		coordinates.insert(coordinates.end(), vertical, vertical + 32);
		return true;
	}

	bool ExtractAttestedCredential(
		const std::vector<unsigned char>& authData,
		std::vector<unsigned char>& credentialId,
		std::vector<unsigned char>& cose,
		std::string& error)
	{
		if (authData.size() < 55 || (authData[32] & kAttestedCredentialData) == 0)
		{
			error = "attested credential data is missing";
			return false;
		}
		const size_t idLength = (static_cast<size_t>(authData[53]) << 8) | authData[54];
		const size_t coseOffset = 55 + idLength;
		if (idLength == 0 || idLength > localfido::kMaximumCredentialIdBytes || coseOffset >= authData.size())
		{
			error = "invalid attested credential length";
			return false;
		}
		credentialId.assign(authData.begin() + 55, authData.begin() + coseOffset);
		cbor_load_result load{};
		CborPtr item(cbor_load(authData.data() + coseOffset, authData.size() - coseOffset, &load));
		if (!item || !cbor_isa_map(item.get()) || !load.read || load.read > 1024 ||
			(!(authData[32] & 0x80) && load.read != authData.size() - coseOffset))
		{
			error = "invalid COSE public key";
			return false;
		}
		cose.assign(authData.begin() + coseOffset, authData.begin() + coseOffset + load.read);
		std::vector<unsigned char> coordinates;
		if (!CoseEs256Coordinates(cose, coordinates))
		{
			error = "credential is not an ES256 public key";
			return false;
		}
		return true;
	}

	struct CredentialDeleter { void operator()(fido_cred_t* value) const { if (value) fido_cred_free(&value); } };
	using CredentialPtr = std::unique_ptr<fido_cred_t, CredentialDeleter>;
}

bool localfido::FidoVerifier::VerifyAssertion(
	const CredentialRecord& credential,
	const std::string& expectedChallenge,
	const std::string& expectedRpId,
	const std::string& expectedOrigin,
	const FIDOSignResponse& response,
	uint32_t& newSignCount,
	std::string& error)
{
	error.clear();
	if (credential.algorithm != kEs256Algorithm) { error = "unsupported credential algorithm"; return false; }
	if (response.assertions.size() != 1) { error = "exactly one assertion is required"; return false; }
	const auto& assertion = response.assertions.front();
	if (assertion.credentialid != credential.credentialId) { error = "credential does not belong to account"; return false; }

	const auto clientData = Convert::Base64URLDecode(response.clientdata);
	const auto authData = Convert::Base64URLDecode(assertion.authenticatordata);
	const auto signature = Convert::Base64URLDecode(assertion.signaturedata);
	const auto credentialId = Convert::Base64URLDecode(assertion.credentialid);
	const auto cosePublicKey = Convert::Base64URLDecode(credential.cosePublicKey);
	std::vector<unsigned char> publicKey;
	if (clientData.empty() || authData.empty() || signature.empty() || credentialId.empty() ||
		credentialId.size() > kMaximumCredentialIdBytes || cosePublicKey.empty() || cosePublicKey.size() > 1024 ||
		!CoseEs256Coordinates(cosePublicKey, publicKey))
	{
		error = "invalid base64url assertion field";
		return false;
	}
	if (!VerifyClientData(clientData, "webauthn.get", expectedChallenge, expectedOrigin, error)) return false;
	uint32_t counter = 0;
	if (!VerifyAuthenticatorData(authData, expectedRpId, counter, error)) return false;
	if ((authData[32] & kAttestedCredentialData) || ((authData[32] & 0x80) != 0) != (authData.size() > 37))
	{
		error = "invalid assertion data flags";
		return false;
	}
	if (credential.signCount && counter <= credential.signCount)
	{
		error = "signature counter did not increase";
		return false;
	}

	fido_assert_t* assertionHandle = fido_assert_new();
	es256_pk_t* key = es256_pk_new();
	if (!assertionHandle || !key)
	{
		if (assertionHandle) fido_assert_free(&assertionHandle);
		if (key) es256_pk_free(&key);
		error = "out of memory";
		return false;
	}
	int result = fido_assert_set_clientdata(assertionHandle, clientData.data(), clientData.size());
	if (result == FIDO_OK) result = fido_assert_set_rp(assertionHandle, expectedRpId.c_str());
	if (result == FIDO_OK) result = fido_assert_set_count(assertionHandle, 1);
	if (result == FIDO_OK) result = fido_assert_set_authdata_raw(assertionHandle, 0, authData.data(), authData.size());
	if (result == FIDO_OK) result = fido_assert_set_sig(assertionHandle, 0, signature.data(), signature.size());
	if (result == FIDO_OK) result = fido_assert_set_up(assertionHandle, FIDO_OPT_TRUE);
	if (result == FIDO_OK) result = fido_assert_set_uv(assertionHandle, FIDO_OPT_TRUE);
	if (result == FIDO_OK) result = es256_pk_from_ptr(key, publicKey.data(), publicKey.size());
	if (result == FIDO_OK) result = fido_assert_verify(assertionHandle, 0, COSE_ES256, key);
	fido_assert_free(&assertionHandle);
	es256_pk_free(&key);
	if (result != FIDO_OK)
	{
		error = std::string("assertion signature verification failed: ") + fido_strerr(result);
		return false;
	}
	newSignCount = counter;
	return true;
}

bool localfido::FidoVerifier::VerifyRegistration(
	const std::string& expectedChallenge,
	const std::string& expectedRpId,
	const std::string& expectedOrigin,
	const std::string& attestationObject,
	const std::string& clientDataJson,
	RegistrationResult& result,
	std::string& error)
{
	error.clear();
	const auto attestation = Convert::Base64URLDecode(attestationObject);
	const auto clientData = Convert::Base64URLDecode(clientDataJson);
	if (attestation.empty() || clientData.empty()) { error = "invalid registration encoding"; return false; }
	if (!VerifyClientData(clientData, "webauthn.create", expectedChallenge, expectedOrigin, error)) return false;

	CredentialPtr credential(fido_cred_new());
	if (!credential) { error = "out of memory"; return false; }
	const char* operation = "set credential type";
	int status = fido_cred_set_type(credential.get(), COSE_ES256);
	if (status == FIDO_OK) { operation = "set RP"; status = fido_cred_set_rp(credential.get(), expectedRpId.c_str(), "Windows FIDO Logon"); }
	if (status == FIDO_OK) { operation = "set client data"; status = fido_cred_set_clientdata(credential.get(), clientData.data(), clientData.size()); }
	if (status == FIDO_OK) { operation = "require user verification"; status = fido_cred_set_uv(credential.get(), FIDO_OPT_TRUE); }
	if (status == FIDO_OK) { operation = "decode attestation object"; status = fido_cred_set_attobj(credential.get(), attestation.data(), attestation.size()); }
	if (status != FIDO_OK)
	{
		error = std::string("registration verification failed while attempting to ") + operation + ": " + fido_strerr(status);
		return false;
	}

	const char* formatValue = fido_cred_fmt(credential.get());
	const std::string format = formatValue ? formatValue : "";
	if (format != "none" && format != "packed") { error = "unsupported attestation format"; return false; }
	if (format == "packed")
	{
		status = fido_cred_x5c_len(credential.get()) > 0 ?
			fido_cred_verify(credential.get()) : fido_cred_verify_self(credential.get());
		if (status != FIDO_OK)
		{
			error = std::string("attestation verification failed: ") + fido_strerr(status);
			return false;
		}
	}

	const BYTE* authDataPtr = fido_cred_authdata_raw_ptr(credential.get());
	const size_t authDataSize = fido_cred_authdata_raw_len(credential.get());
	if (!authDataPtr || authDataSize == 0) { error = "registration omitted authenticator data"; return false; }
	std::vector<unsigned char> authData(authDataPtr, authDataPtr + authDataSize);
	uint32_t signCount = 0;
	if (!VerifyAuthenticatorData(authData, expectedRpId, signCount, error)) return false;

	std::vector<unsigned char> extractedId, cose;
	if (!ExtractAttestedCredential(authData, extractedId, cose, error)) return false;
	const BYTE* parsedIdPointer = fido_cred_id_ptr(credential.get());
	const size_t parsedIdLength = fido_cred_id_len(credential.get());
	if (!parsedIdPointer || parsedIdLength == 0) { error = "registration omitted credential ID"; return false; }
	const std::vector<unsigned char> parsedId(parsedIdPointer, parsedIdPointer + parsedIdLength);
	if (parsedId != extractedId) { error = "credential ID mismatch in attestation"; return false; }

	result = {};
	result.credentialId = Convert::Base64URLEncode(extractedId);
	result.cosePublicKey = Convert::Base64URLEncode(cose);
	result.aaguid = Convert::Base64URLEncode(authData.data() + 37, 16);
	result.algorithm = kEs256Algorithm;
	result.signCount = signCount;
	if (result.credentialId.empty() || result.cosePublicKey.empty()) { error = "registration omitted credential material"; return false; }
	return true;
}
