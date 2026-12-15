#pragma once
#include <cstdint>
#include <string>
#include <vector>

struct FIDORegistrationRequest
{
	std::string rpId, rpName, userName, userDisplayName, userId, challenge;
	std::vector<std::string> excludeCredentials;
	uint64_t deadlineMs = 0;
};
