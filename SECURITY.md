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
  browser/origin policy, login admission, schema migrations, provisioning and
  password replacement;
- the `strongroom-rails` gem: its HTTP client, cookie handling, Rails helpers,
  resolver and Warden strategy;
- the `strongroomd` gem: its platform gems and the launcher's manifest and
  checksum verification of the bundled binaries.

Out of scope:

- deployments that ignore the documented requirements, for example a public
  listener reachable without a TLS-terminating proxy, a non-loopback admin
  listener exposed to untrusted networks, an untrusted proxy listed in
  `trusted_proxies`, or a world-readable database URL;
- features the README lists as not implemented (registration, recovery, MFA,
  OAuth2/OIDC, distributed rate limits). Their absence is not a vulnerability,
  but a flaw in how the existing code behaves without them is;
- vulnerabilities in dependencies that Strongroom does not make exploitable; report
  those upstream.
