#include "FidoTestData.h"

void TestFidoCancellation();

int main()
{
	try
	{
		fido_init(0);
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
