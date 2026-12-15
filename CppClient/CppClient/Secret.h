#pragma once

#include <Windows.h>
#include <string>

template<typename Character>
void ClearSecret(std::basic_string<Character>& value) noexcept
{
	if (!value.empty()) SecureZeroMemory(value.data(), value.size() * sizeof(Character));
	value.clear();
}

template<typename String>
struct SecretGuard
{
	String& value;
	explicit SecretGuard(String& secret) noexcept : value(secret) {}
	SecretGuard(const SecretGuard&) = delete;
	~SecretGuard() { ClearSecret(value); }
};

template<typename Json>
struct PasswordGuard
{
	Json& request;
	explicit PasswordGuard(Json& value) noexcept : request(value) {}
	PasswordGuard(const PasswordGuard&) = delete;
	~PasswordGuard()
	{
		auto field = request.find("password");
		if (field != request.end() && field->is_string()) ClearSecret(field->template get_ref<std::string&>());
	}
};
