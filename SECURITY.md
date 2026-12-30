# Security policy

## Reporting a vulnerability

Report vulnerabilities privately through GitHub's private vulnerability
reporting: <https://github.com/seuros/strongroom/security/advisories/new>.

security contact: see repository security policy

Do not open a public issue, pull request or discussion for a suspected
vulnerability, and do not include working exploits against systems you do not
own. Please include:

- the affected component (crate, binary or gem) and version or commit;
- the configuration involved (redact database URLs, hashes and tokens);
- steps to reproduce, and what an attacker gains.

Fixes are released as a new version and published with a GitHub security
advisory.

## Supported versions

Strongroom is pre-1.0. Only the latest 0.x release receives security fixes; there
are no backports to earlier 0.x releases.

| Version | Supported |
| --- | --- |
| latest 0.x | yes |
| older 0.x | no |

## Scope

In scope:

- `strongroom-core`, `strongroom-http`, `strongroom` and `strongroomd` (the `strongroomd` and
  `strongroom-admin` binaries): credential verification, session tokens, cookies,
  browser/origin policy, admission budgets, schema migrations, provisioning,
  password replacement (including its compare-and-swap form), imports over the
  service API, self-service registration and its cancellation, verification
  links and their confirmation, password recovery links and their completion
  (which ends every session of the user in the org, in every app, and the
  user's other recovery links, and refuses unverified identities), self-service
  password change (which ends every other session family of the user in the
  org, in every app, and refuses an unverified identity), account suspension,
  reinstatement and session revocation (which leave no live session of the
  user in the org behind), the unverified-login grace policy, the daemon's
  retention sweeps and their lock, the service listener and its keys, the
  event feed, second factors (TOTP, recovery codes, login challenges and their
  lockout), passkeys, federated login (ID-token verification, managed
  authorization-code login, the GitHub and Discord profiles, linking and
  unlinking), operator factor recovery, audience tokens and their key set, and
  delegated grants (clients and their metadata documents, codes, access and
  refresh tokens, personal access tokens);
- the `strongroom` SDK's OAuth 2.1 adapter, service and public API clients, and
  offline audience-token verification;
- the `strongroom-rails` gem: its HTTP client (including the service API and
  its key), cookie handling, Rails helpers, resolver and Warden strategy;
- the `strongroomd` gem: its platform gems and the launcher's manifest and
  checksum verification of the bundled binaries.

Out of scope:

- deployments that ignore the documented requirements, for example a public
  listener reachable without a TLS-terminating proxy, a non-loopback admin or
  service listener exposed to untrusted networks, an untrusted proxy listed in
  `trusted_proxies`, a service key shared with a browser or committed to a
  repository, or a world-readable database URL;
- mail delivery of verification and recovery links and the pages that confirm
  and complete them, which the application provides, including how the
  application answers its own users when asked for a recovery link;
- features the README lists as not implemented (sending mail, importing MFA
  enrollments, an OAuth2 or OpenID Connect server, a remote admin API,
  distributed rate limits). Their absence is not a vulnerability,
  but a flaw in how the existing code behaves without them is;
- vulnerabilities in dependencies that Strongroom does not make exploitable; report
  those upstream.
