#pragma once

#include <string>

struct FIDORegistrationResponse
{
	std::string credentialId, attestationObject, clientDataJSON;
};
