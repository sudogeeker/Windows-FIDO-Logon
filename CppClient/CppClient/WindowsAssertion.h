#pragma once

#include "LocalFidoTypes.h"
#include <functional>

namespace localfido
{
	HRESULT WindowsAssertion(HWND owner, const AuthenticationChallenge& challenge, FIDOSignResponse& response,
		const std::function<bool()>& shouldContinue);
}
