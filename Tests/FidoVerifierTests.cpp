#include "FidoTestData.h"
#include "FIDODevice.h"
#include "WindowsAssertion.h"

void TestFidoCancellation();

int main()
{
	try
	{
		fido_init(0);
		Require(FIDODevice::SupportsEs256(0, {}) && FIDODevice::SupportsEs256(2, [](size_t index) {
			return index == 0 ? -257 : COSE_ES256;
		}) && !FIDODevice::SupportsEs256(1, [](size_t) { return -257; }), "optional CTAP algorithm list mishandled");
		Require(Convert::Base64URLDecode("AQIDBA") == std::vector<unsigned char>({ 1, 2, 3, 4 }), "valid base64url rejected");
		Require(Convert::Base64URLDecode("AQIDBA==").empty(), "padded base64url accepted");
		Require(Convert::Base64URLDecode("AQID+_").empty(), "mixed base64 alphabet accepted");
		Require(Convert::Base64URLDecode("A").empty(), "invalid base64url length accepted");
		Require(Convert::Base64URLDecode("AB").empty(), "non-canonical base64url accepted");
		Fixture fixture;
		const auto registrationClient = ClientData("webauthn.create", fixture.registrationChallenge, fixture.origin);
		const std::vector<unsigned char> registrationClientBytes(registrationClient.begin(), registrationClient.end());
		const auto encoded = Convert::Base64URLEncode(registrationClientBytes);
		localfido::RegistrationResult registration;
		std::string error;
		for (const auto format : { Attestation::None, Attestation::Self, Attestation::Certificate })
		{
			if (!localfido::FidoVerifier::VerifyRegistration(fixture.registrationChallenge, fixture.rpId, fixture.origin,
				fixture.AttestationObject(0x45, format), encoded, registration, error))
				throw std::runtime_error("valid registration rejected: " + error);
			if (format != Attestation::None)
				Require(!localfido::FidoVerifier::VerifyRegistration(fixture.registrationChallenge, fixture.rpId, fixture.origin,
					fixture.AttestationObject(0x45, format, true), encoded, registration, error), "corrupt packed signature accepted");
		}
		Require(!localfido::FidoVerifier::VerifyRegistration("wrong", fixture.rpId, fixture.origin,
			fixture.AttestationObject(), encoded, registration, error), "registration challenge tamper accepted");
		Require(!localfido::FidoVerifier::VerifyRegistration(fixture.registrationChallenge, fixture.rpId, "https://wrong",
			fixture.AttestationObject(), encoded, registration, error), "registration origin tamper accepted");
		Require(!localfido::FidoVerifier::VerifyRegistration(fixture.registrationChallenge, "wrong.local", fixture.origin,
			fixture.AttestationObject(), encoded, registration, error), "registration RP tamper accepted");
		Require(!localfido::FidoVerifier::VerifyRegistration(fixture.registrationChallenge, fixture.rpId, fixture.origin,
			fixture.AttestationObject(0x41), encoded, registration, error), "registration missing UV accepted");
		Require(!localfido::FidoVerifier::VerifyRegistration(fixture.registrationChallenge, fixture.rpId, fixture.origin,
			fixture.AttestationObject(0x44), encoded, registration, error), "registration missing UP accepted");
		Require(!localfido::FidoVerifier::VerifyRegistration(fixture.registrationChallenge, fixture.rpId, fixture.origin,
			fixture.AttestationObject(), "A", registration, error), "malformed registration encoding accepted");
		Fixture boundary;
		localfido::RegistrationResult largest;
		boundary.credentialId.resize(localfido::kMaximumCredentialIdBytes);
		Require(localfido::FidoVerifier::VerifyRegistration(boundary.registrationChallenge, boundary.rpId, boundary.origin,
			boundary.AttestationObject(), encoded, largest, error), "maximum credential ID rejected");
		boundary.credentialId.push_back(1);
		Require(!localfido::FidoVerifier::VerifyRegistration(boundary.registrationChallenge, boundary.rpId, boundary.origin,
			boundary.AttestationObject(), encoded, largest, error), "oversized credential ID accepted");

		localfido::CredentialRecord record;
		record.credentialId = registration.credentialId;
		record.cosePublicKey = registration.cosePublicKey;
		record.algorithm = registration.algorithm;
		uint32_t counter = 0;
		auto assertion = fixture.Assertion();
		localfido::AuthenticationChallenge challenge;
		challenge.enforced = true;
		challenge.origin = fixture.origin;
		challenge.request.challenge = fixture.assertionChallenge;
		challenge.request.rpId = fixture.rpId;
		challenge.request.allowCredentials = { record.credentialId };
		challenge.request.deadlineMs = GetTickCount64() + 30000;
		auto cancelled = assertion;
		Require(localfido::WindowsAssertion(nullptr, challenge, cancelled, [] { return false; }) == HRESULT_FROM_WIN32(ERROR_CANCELLED)
			&& cancelled.assertions.empty() && cancelled.clientdata.empty(), "WebAuthn ignored cancellation or leaked old results");
		challenge.request.deadlineMs = GetTickCount64();
		Require(localfido::WindowsAssertion(nullptr, challenge, cancelled, {}) == HRESULT_FROM_WIN32(ERROR_TIMEOUT),
			"WebAuthn restarted an expired challenge");
		challenge.origin = "https://wrong";
		Require(localfido::WindowsAssertion(nullptr, challenge, cancelled, {}) == E_INVALIDARG, "WebAuthn accepted a foreign origin");
		Require(localfido::FidoVerifier::VerifyAssertion(record, fixture.assertionChallenge, fixture.rpId, fixture.origin,
			assertion, counter, error) && counter == 1, "valid assertion rejected");
		Require(!localfido::FidoVerifier::VerifyAssertion(record, "wrong", fixture.rpId, fixture.origin, assertion, counter, error), "assertion challenge tamper accepted");
		Require(!localfido::FidoVerifier::VerifyAssertion(record, fixture.assertionChallenge, fixture.rpId, "https://wrong", assertion, counter, error), "assertion origin tamper accepted");
		Require(!localfido::FidoVerifier::VerifyAssertion(record, fixture.assertionChallenge, "wrong.local", fixture.origin, assertion, counter, error), "assertion RP tamper accepted");
		auto wrongCredential = assertion;
		wrongCredential.assertions[0].credentialid = "AQID";
		Require(!localfido::FidoVerifier::VerifyAssertion(record, fixture.assertionChallenge, fixture.rpId, fixture.origin, wrongCredential, counter, error), "credential/SID ownership mismatch accepted");
		auto badSignature = assertion;
		badSignature.assertions[0].signaturedata[0] = badSignature.assertions[0].signaturedata[0] == 'A' ? 'B' : 'A';
		Require(!localfido::FidoVerifier::VerifyAssertion(record, fixture.assertionChallenge, fixture.rpId, fixture.origin, badSignature, counter, error), "signature tamper accepted");
		auto malformedEncoding = assertion;
		malformedEncoding.assertions[0].authenticatordata += "=";
		Require(!localfido::FidoVerifier::VerifyAssertion(record, fixture.assertionChallenge, fixture.rpId, fixture.origin, malformedEncoding, counter, error), "malformed assertion encoding accepted");
		Require(!localfido::FidoVerifier::VerifyAssertion(record, fixture.assertionChallenge, fixture.rpId, fixture.origin, fixture.Assertion(0x04), counter, error), "missing UP accepted");
		Require(!localfido::FidoVerifier::VerifyAssertion(record, fixture.assertionChallenge, fixture.rpId, fixture.origin, fixture.Assertion(0x01), counter, error), "missing UV accepted");
		for (const auto flags : { 0x0d, 0x15, 0x1d, 0x45, 0x85 })
			Require(!localfido::FidoVerifier::VerifyAssertion(record, fixture.assertionChallenge, fixture.rpId, fixture.origin,
				fixture.Assertion(static_cast<unsigned char>(flags)), counter, error), "unsupported authenticator flags accepted");
		for (const auto suffix : { "\"crossOrigin\":true", "\"topOrigin\":\"https://elsewhere\"",
			"\"crossOrigin\":\"false\"", "\"crossOrigin\":true,\"crossOrigin\":false" })
		{
			const auto data = challenge.request.ClientData(fixture.origin);
			const auto altered = data.substr(0, data.find("\"crossOrigin\"")) + suffix + "}";
			Require(!localfido::FidoVerifier::VerifyAssertion(record, fixture.assertionChallenge, fixture.rpId, fixture.origin,
				fixture.Assertion(0x05, 1, altered), counter, error), "signed cross-origin or ambiguous JSON accepted");
		}
		Require(!localfido::FidoVerifier::VerifyRegistration(fixture.registrationChallenge, fixture.rpId, fixture.origin,
			fixture.AttestationObject(0x4d), encoded, registration, error), "backup-eligible registration accepted");
		auto invalidKey = record;
		auto cose = Convert::Base64URLDecode(record.cosePublicKey);
		Require(!cose.empty() && cose.front() == 0xa5, "unexpected COSE fixture");
		cose.front() = 0xa6;
		cose.insert(cose.end(), { 0x01, 0xf6 });
		invalidKey.cosePublicKey = Convert::Base64URLEncode(cose);
		Require(!localfido::FidoVerifier::VerifyAssertion(invalidKey, fixture.assertionChallenge, fixture.rpId, fixture.origin,
			assertion, counter, error), "duplicate COSE field with wrong type accepted");
		record.signCount = 10;
		Require(!localfido::FidoVerifier::VerifyAssertion(record, fixture.assertionChallenge, fixture.rpId, fixture.origin, fixture.Assertion(0x05, 9), counter, error), "counter rollback accepted");
		Require(!localfido::FidoVerifier::VerifyAssertion(record, fixture.assertionChallenge, fixture.rpId, fixture.origin, fixture.Assertion(0x05, 0), counter, error), "counter reset to zero accepted");
		TestFidoCancellation();
		std::cout << "FidoVerifierTests passed\n";
		return 0;
	}
	catch (const std::exception& exception)
	{
		std::cerr << "FidoVerifierTests failed: " << exception.what() << "\n";
		return 1;
	}
}
