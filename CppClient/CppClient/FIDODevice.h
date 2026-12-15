#pragma once

#include "FIDORegistrationRequest.h"
#include "FIDORegistrationResponse.h"
#include "FIDOSignRequest.h"
#include "FIDOSignResponse.h"

#include <fido.h>
#include <functional>
#include <string>
#include <vector>

// USB HID, CTAP2, ES256-only authenticator wrapper used by LogonUI and the manager.
class FIDODevice
{
public:
	static std::vector<FIDODevice> GetDevices(const std::function<bool()>& shouldContinue = {},
		uint64_t deadlineMs = 0);
	static int SelectByTouch(const std::vector<FIDODevice>& devices, size_t& selected,
		const std::function<bool()>& shouldContinue = {}, uint64_t deadlineMs = 0);

	FIDODevice() = default;

	int Sign(const FIDOSignRequest& request, const std::string& origin, const std::string& pin,
		FIDOSignResponse& response, const std::function<bool()>& shouldContinue = {}) const;
	FIDORegistrationResponse Register(const FIDORegistrationRequest& request,
		const std::string& origin, const std::string& pin, const std::function<bool()>& shouldContinue = {});
	void SetInitialPin(const std::string& newPin, uint64_t deadlineMs, const std::function<bool()>& shouldContinue);

	bool HasPin() const noexcept { return _hasPin; }
	std::string ToString() const;
	static bool SupportsEs256(size_t count, const std::function<int(size_t)>& algorithm);

private:
	bool ReadCapabilities(uint64_t deadlineMs, const std::function<bool()>& shouldContinue);
	static std::string BuildAttestationObject(fido_cred_t* credential);

	std::string _path;
	std::string _manufacturer;
	std::string _product;
	bool _hasPin = false;
};
