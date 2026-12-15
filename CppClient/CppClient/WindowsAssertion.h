#pragma once

#include "LocalFidoTypes.h"
#include <functional>

namespace localfido
{
	enum class CredUiDesktop { Interactive, Secure, Unavailable };
	CredUiDesktop CurrentCredUiDesktop() noexcept;

	HRESULT WindowsAssertion(HWND owner, const AuthenticationChallenge& challenge, FIDOSignResponse& response,
		const std::function<bool()>& shouldContinue);
}
