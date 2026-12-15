# Architecture

## Login path

1. LogonUI supplies its user array to the V2 Credential Provider and owns the native user chooser, display names and account pictures. The provider offers one SID-bound credential for each supplied local identity. When Windows requests `CPAO_EMPTY_LOCAL`, an anonymous "Other user" credential accepts a local username and password. The provider does not force a default user or enumerate a separate account list.
2. Each credential owns separate password, PIN, mode and authentication state. The provider resolves the account through local SAM APIs and obtains its SID; a named tile must match its bound SID. UPN and non-local domain syntax are rejected. Deselecting/disconnecting, changing an anonymous username, or replacing the user array clears secrets and authorization. Credentials retained from an old enumeration cannot authenticate or serialize.
3. The provider asks the LocalSystem Broker for a one-use authentication challenge over the local Named Pipe.
4. If the SID is not enforced, the provider immediately serializes the password for Windows LSA. The Credential Provider Filter hides this provider while enforcement is disabled so the system's native password provider remains the only local sign-in option.
5. If enforced, the provider enumerates only CTAP2 ES256 USB HID devices, allows device selection, requests PIN/user verification and touch, and returns the assertion to the Broker. The first password submission transitions directly to this step without a second confirmation click.
6. The Broker validates the session owner, expiry, challenge, HTTPS origin, RP ID hash, UP, UV, credential/SID ownership, ES256 signature, and signature counter. A challenge expires after 120 seconds on the machine's monotonic clock. Device discovery, touch selection, PIN entry and assertion share that deadline, less a five-second submission reserve. An expired attempt clears the PIN and needs a fresh challenge.
7. Only after success does the provider serialize the original password to LSA. A Windows password error invalidates the FIDO state and requires a new ceremony.

## Native LogonUI presentation

`ICredentialProviderSetUserArray` and `ICredentialProviderCredential2` associate this sign-in method with Windows user tiles. `IConnectableCredentialProviderCredential` remains available for the FIDO ceremony. A missing/empty user array does not trigger independent SAM enumeration or invent an anonymous tile. Connected identity providers are excluded. Account options and enumeration errors never publish a partial list.

Windows renders custom/default user avatars and applies the default-picture policy. The provider does not read or replace `user.bmp`, `user.jpg`, account-picture registry entries, or per-profile image caches. Its embedded `tileimage.bmp` supplies a 72×72 **sign-in method icon**, marked `CPFG_CREDENTIAL_PROVIDER_LOGO`, with a separate localized `CPFG_CREDENTIAL_PROVIDER_LABEL`. It does not replace the user's portrait. Windows controls the exact appearance on each OS version.

The duplicate product heading is hidden. Named tiles focus the password field; "Other user" focuses the username field. Status text is replaced as authentication progresses, and the submit arrow follows the password, key PIN or confirmation-password field. Provider filtering and Broker enforcement are unchanged; V2 integration does not re-enable alternate password/Hello methods when filtering is active. The legacy `no_default` setting no longer changes selection: this provider always lets LogonUI choose the user.

## Local state

The Broker creates one stable RP ID per installation: `wfl-<128-bit machine id>.login.local`, with origin `https://<rp-id>`. It does not derive this value from the computer name. The service remains `SERVICE_START_PENDING` until the primary vault and account policies have been reconciled and the local pipe exists. Initialization failure reports `SERVICE_STOPPED` with an error, never a transient `SERVICE_RUNNING`.

The vault is `%ProgramData%\Windows FIDO Logon\credentials.dat`. Only a fresh MSI installation provisions an empty vault, before the Broker starts. Repairs, upgrades and runtime requests use the existing primary. Its JSON payload is protected using machine-scope DPAPI. For updates the Broker validates and backs up the current primary, flushes the protected replacement and performs a write-through rename. A failed update can roll back its own uncommitted changes. At startup and during authentication, a missing, corrupt or unreadable primary blocks Broker operations; a `.bak` may predate enforcement or key revocation and is never selected as a runtime fallback. File ACLs permit only SYSTEM and Administrators.

Each credential stores the owning SID, credential ID, exact COSE public key, algorithm `-7`, AAGUID, label, creation time, and signature counter. Passwords, PINs, private keys, and challenges are not stored. An account holds up to 64 credentials with IDs up to 1,024 bytes. The 160 KiB pipe limit accommodates the full public list including JSON escaping. Both plaintext and DPAPI output are bounded at 4 MiB per vault; authenticator-specific limits still apply.

Each request uses one validated account snapshot. Before a write the Broker verifies the primary's machine ID and revision, then increments the revision in the replacement. Legacy vaults start at revision zero. An unchanged counter does not trigger a vault rewrite. Policy synchronization repairs discrepancies but skips unchanged registry values.

## Management ceremonies

Manager starts as the invoking local account. Adding a key requires that account's Windows password. Manager collects the device choice and PIN before requesting the FIDO challenge and sets a new device PIN only after authorization. The new key creates a discoverable credential with PIN/UV and touch, and the Broker verifies the registration response and saves it directly. No existing-key assertion or additional new-key assertion is requested. With `none` attestation, the Broker validates the registration fields but does not independently verify possession of the private key during enrollment.

Removal requires the current Windows password, not a key or PIN. Manager and Broker both prevent removing the last enforced credential. Tests restrict the challenge and assertion to the selected credential ID. A failed status read clears the list, marks policy unknown and disables dependent actions until a successful refresh.

Enabling or disabling MFA requires the account password and an elevated administrator. An already elevated owner can apply policy directly. Otherwise the Broker issues a one-use approval for that account and action. Manager launches an elevated confirmation window with only the opaque approval ID. If Windows restricts direct HID access, a separate approval can authorize one USB registration or selected-key test. The FIDO challenge starts only when the helper is ready to use the key. See the [security model](security-model.md) for the identity checks.

Manager warns before enabling with a single key. Manager and Broker recognize Windows GenericFilter by CLSID and the System32/credprovs.dll registration, without loading the DLL or checking Authenticode. This does not establish publisher trust. Other global filters require explicit administrator confirmation.

Manager runs Broker and USB work on a worker, dispatching dialogs and control changes to the UI thread. **Cancel** and closing the window signal USB cancellation. A completed credential creation takes precedence over simultaneous cancellation; Manager submits it and checks the returned credential ID against a fresh status if the commit response is lost. This cannot undo writes made by the key. Closing waits for outstanding work. Broker client transfers time out after 15 seconds; USB opens and capability queries each get at most five seconds within the remaining budget.

## Maintenance

The per-machine installer disables partial maintenance, restricts writes to SYSTEM and configures service restart on failure. Only a fresh install may start without a policy. Repair, major upgrade and uninstall require explicitly disabled MFA. After stopping the service and before removing files, an embedded Broker validator rechecks the 64-bit registry policy, empty enforced-SID list and non-enforcing primary vault as SYSTEM. Upgrades preserve the data component; only a fresh installation initializes the vault.
