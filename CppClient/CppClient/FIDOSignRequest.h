#pragma once

#include <cstdint>
#include <string>
#include <vector>

struct FIDOSignRequest
{
	std::vector<std::string> allowCredentials;
	std::string challenge, rpId;
	uint64_t deadlineMs = 0;

	std::string ClientData(const std::string& origin) const
	{
		return "{\"type\":\"webauthn.get\",\"challenge\":\"" + challenge +
			"\",\"origin\":\"" + origin + "\",\"crossOrigin\":false}";
	}
};
