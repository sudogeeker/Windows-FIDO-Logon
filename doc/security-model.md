# Security model and limitations

## Enforced properties

- Broker sessions are random, caller-S SID-bound, valid for at most 120 seconds, and consumed before validation to prevent replay.
- The Named Pipe ACL allows authenticated users to connect, while every operation is authorized using Named Pipe impersonation. Cross-SID management requires an elevated administrator where explicitly supported.
- Registration accepts only discoverable CTAP2 ES256 credentials with UP and UV. Both `none` and `packed` attestation objects are parsed locally; `packed` signatures are verified, adding any key is authorized by the current local account password only. No existing-key or post-registration assertion is required. The new key still performs its PIN/UV and touch ceremony to create the credential.
- Assertions bind challenge, origin, RP ID, credential ID, and account SID. A non-zero signature counter that does not increase is rejected.
- An enforced SID fails closed if the Broker, vault, USB device, PIN/UV, touch, or signature verification is unavailable.
- For local logon and unlock, only an explicit 64-bit registry `REG_DWORD` value of `0` for `enable_filter` selects the native providers. A missing, unreadable or invalid value selects the FIDO provider, which must obtain an authoritative decision from the Broker.
- The running Broker neither creates a replacement vault nor authenticates from a backup. If the primary is lost, use offline recovery with an independently verified current copy; an older backup may contain revoked keys or predate MFA enablement.
- The runtime has no TCP/HTTP listener or outbound-network feature.

## Boundary

The Filter hides other LogonUI providers for local Logon and Unlock. A Credential Provider is not an LSA authentication package, so this does not cover RDP, network logon, CredUI, service logon, scheduled tasks, or another direct LSA path. A local administrator or an attacker with offline disk-write capability can disable or replace Credential Providers and is outside this boundary.

There is no emergency administrator, recovery code, or password-only fallback. Losing both keys for an enforced account requires offline WinRE repair or reinstall. Operational recovery procedures and signed rescue media must be prepared before rollout.
