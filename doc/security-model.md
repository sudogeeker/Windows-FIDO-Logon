# Security model and limitations

## Enforced properties

- FIDO sessions use random IDs, are bound to the issuing caller's SID, expire after 120 seconds and are consumed before validating the response. Cancelling a Manager operation discards its pending session when the Broker is reachable.
- The pipe rejects remote clients. Before sending data, the client checks that the pipe server PID matches the running, own-process LocalSystem Broker in Service Control Manager. It also checks the process token when accessible. Standard users may lack token-query access; the SCM check is always required. The client grants identification-level impersonation, and the Broker obtains the caller SID, elevation and Windows session from the pipe token.
- Registration requests a discoverable CTAP2 ES256 credential with UP and UV. Both `none` and `packed` attestation objects are parsed locally; `packed` signatures are verified. No existing-key or post-registration assertion is required. The new key still performs its PIN/UV and touch ceremony.
- Enrollment, removal and policy changes require the original local user's password. The Broker verifies the resulting Windows logon token SID against the caller. Device PINs are not sent to the Broker. A key test requires an assertion for the selected ID, not the Windows password.
- Policy changes require an elevated administrator. A non-elevated caller requests a one-use approval bound to the caller's local account, operation and Windows session. If USB access needs elevation, registration and testing use the same mechanism, bound to the requested label or credential ID. Only the approval ID is passed on the command line, never a password, PIN or target SID. The elevated helper obtains the details from the Broker, displays the action, account and SID, and defaults to denial. The Broker checks elevation, session, account identity, operation, key count and expiration before applying the action. Any resulting USB challenge requires the approving administrator in the same session and remains scoped to the original account.
- Assertions bind challenge, origin, RP ID, credential ID, and account SID. A non-zero signature counter that does not increase is rejected.
- An enforced SID fails closed if the Broker, vault, USB device, PIN/UV, touch, or signature verification is unavailable.
- For local logon and unlock, only an explicit 64-bit registry `REG_DWORD` value of `0` for `enable_filter` selects the native providers. A missing, unreadable or invalid value selects the FIDO provider, which must obtain an authoritative decision from the Broker.
- The running Broker neither creates a replacement vault nor authenticates from a backup. If the primary is lost, use offline recovery with an independently verified current copy; an older backup may contain revoked keys or predate MFA enablement.
- Repair, upgrade and uninstall require an explicit disabled policy, a valid empty `EnforcedSids` list and a readable primary with no enforced account. A missing policy is allowed only for fresh installation.
- The runtime has no TCP/HTTP listener or outbound-network feature.

## Boundary

The Filter hides other LogonUI providers for local Logon and Unlock. A Credential Provider is not an LSA authentication package, so this does not cover RDP, network logon, CredUI, service logon, scheduled tasks, or another direct LSA path. A local administrator or an attacker with offline disk-write capability can disable or replace Credential Providers and is outside this boundary.

There is no emergency administrator, recovery code, or password-only fallback. Losing both keys for an enforced account requires offline WinRE repair or reinstall. Operational recovery procedures and signed rescue media must be prepared before rollout.
