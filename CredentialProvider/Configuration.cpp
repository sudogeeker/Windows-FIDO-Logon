#include "Configuration.h"

#include "Secret.h"

void Configuration::ClearSecrets()
{
	ClearSecret(credential.password);
	ClearSecret(credential.fidoPin);
	ClearSecret(credential.newPassword1);
	ClearSecret(credential.newPassword2);
}
