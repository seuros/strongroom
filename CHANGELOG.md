# Changelog

## [0.24.0](https://github.com/seuros/strongroom/compare/v0.23.0...v0.24.0) (2027-01-01)


### ⚠ BREAKING CHANGES

* **rails:** ActiveSupport::Cache::FileStore is no longer a verified consent-transaction backend: concurrent deletes of one entry succeed for several callers on APFS, so a transaction could be consumed more than once. Rails 8.1.4, pg 1.7.1, padded_cell 0.6.1 and minitest 6.1 are now the minimum.
* **sdk:** approve, passkey and federated_login take a device argument, OidcStepUp gains ceremony and assertion, and ApprovalError, LocalError and PublicError each gain a variant.

### Features

* **core:** accept only attested authenticator models in a namespace ([9fcd0cd](https://github.com/seuros/strongroom/commit/9fcd0cd95a166af7f5ec5c4c2d8968eb3e133642))
* **core:** enrol a hardware key as a second factor only, and list passkeys ([ade940d](https://github.com/seuros/strongroom/commit/ade940d1c478d2f3c6a398103d986f187f345850))
* **core:** user devices that sessions and delegated grants link to ([5ef8eff](https://github.com/seuros/strongroom/commit/5ef8effb5a7287994335879160149ae85cfd1809))
* **http:** declare a device at sign-in and manage devices over the service API ([a161fb9](https://github.com/seuros/strongroom/commit/a161fb9d3a0d8c40375e09f4395fb04455e04bbd))
* **rails:** devices, and raise the dependency floors ([73ca447](https://github.com/seuros/strongroom/commit/73ca4478823379b6daaa0a11ea6bebc3ec80b917))
* **sdk:** devices, and the rest of the public listener ([8995659](https://github.com/seuros/strongroom/commit/89956595ed8f38bafe71048e1160e0ff28116f5f))
* **sdk:** security key enrolment and the passkey listing ([ad322c0](https://github.com/seuros/strongroom/commit/ad322c04103b65a7d5dac87ca4ea939025ac3221))
* **sdk:** the attested model on a listed passkey ([2814720](https://github.com/seuros/strongroom/commit/281472040fa7a61e1450add369afafdae4a7b780))


### Bug Fixes

* refuse control characters in a model name, and read older passkey listings ([65038b5](https://github.com/seuros/strongroom/commit/65038b55a0da3cd7ba9c7c49aab72438b3f43387))

## [0.23.0](https://github.com/seuros/strongroom/compare/v0.22.0...v0.23.0) (2026-12-29)


### Features

* **cli:** add file and URL completion hints to command specs ([4c96bec](https://github.com/seuros/strongroom/commit/4c96becb16e9bb5198df2223869d707636bc4a9a))


### Bug Fixes

* **deps:** upgrade workspace crates and handle fallible Jiff timestamps ([9f40eb3](https://github.com/seuros/strongroom/commit/9f40eb3e3772b9a3a726be90145f2e1ef995c828))


### Performance Improvements

* **http:** refresh client documents in place and evict in batches ([eecfb95](https://github.com/seuros/strongroom/commit/eecfb9587b9dc6b3cfc51d5175ef8b9650b77435))
* **oauth:** parse resource URLs once and format scopes inline ([1e2c772](https://github.com/seuros/strongroom/commit/1e2c772abadfa06acceecf76b13aac62264d5fa0))
* **oauth:** sweep expired transactions only at capacity ([bf58ef8](https://github.com/seuros/strongroom/commit/bf58ef81c29131cb09310f728b659b2ab3e232dc))

## [0.22.0](https://github.com/seuros/strongroom/compare/v0.21.0...v0.22.0) (2026-12-26)


### Features

* **auth:** manage OIDC and GitHub/Discord sign-in with app-owned callbacks ([dbe636b](https://github.com/seuros/strongroom/commit/dbe636bf248c48d62c624bc4a4ac9df8e5ffccfd))
* **auth:** merge managed federated login and drop migration filename check ([a121f16](https://github.com/seuros/strongroom/commit/a121f1651773d462f41d929430693c3b6df5e000))

## [0.21.0](https://github.com/seuros/strongroom/compare/v0.20.0...v0.21.0) (2026-12-22)


### Features

* **admin:** replace-password finds a registered account by its registration binding ([2220079](https://github.com/seuros/strongroom/commit/2220079204f094f61e6f846ee7192ef9dcaebd21))


### Bug Fixes

* **sdk:** name the required scope in 401 challenges ([a5e3372](https://github.com/seuros/strongroom/commit/a5e3372701697cd4974bdcdb3d802d2cfc015bb1))

## [0.20.0](https://github.com/seuros/strongroom/compare/v0.19.0...v0.20.0) (2026-12-15)


### Features

* **strongroom-admin:** replace-password reaches a member by username ([556ef33](https://github.com/seuros/strongroom/commit/556ef334feeb1b6840ad9e8c98e250e1e082129f))

## [0.19.0](https://github.com/seuros/strongroom/compare/v0.18.0...v0.19.0) (2026-12-15)


### ⚠ BREAKING CHANGES

* **strongroom-core:** fresh installs only, no upgrade paths

### Features

* **strongroom:** Client ID Metadata Documents may allow, not only prefer, the public-client flow ([cbb85d2](https://github.com/seuros/strongroom/commit/cbb85d2c085229e75127386c2d4645610fd638da))


### Code Refactoring

* **strongroom-core:** fresh installs only, no upgrade paths ([c24a1bd](https://github.com/seuros/strongroom/commit/c24a1bd5f2a94c7ed3cce44683f444458e0b6c97))

## [0.18.0](https://github.com/seuros/strongroom/compare/v0.17.0...v0.18.0) (2026-12-14)


### ⚠ BREAKING CHANGES

* **strongroom:** response_mode=fragment and private-use redirect URIs at the authorization endpoint

### Features

* **strongroom-http:** refresh retries within a grace window and single-grant revocation ([19635f0](https://github.com/seuros/strongroom/commit/19635f0e12689a4cef4c01fe49dab42983ef01e4))
* **strongroom:** response_mode=fragment and private-use redirect URIs at the authorization endpoint ([30b58a1](https://github.com/seuros/strongroom/commit/30b58a14896be7528709758b25621b4f9815b1ba))

## [0.17.0](https://github.com/seuros/strongroom/compare/v0.16.0...v0.17.0) (2026-12-13)


### Features

* **strongroom-http:** change a username ([3f6c112](https://github.com/seuros/strongroom/commit/3f6c112c65507364660430fdb373b6b815e6d2d4))
* **strongroom-http:** close an account for good ([3f6c112](https://github.com/seuros/strongroom/commit/3f6c112c65507364660430fdb373b6b815e6d2d4))
* **strongroom-http:** list a member's sessions and end one sign-in ([3f6c112](https://github.com/seuros/strongroom/commit/3f6c112c65507364660430fdb373b6b815e6d2d4))
* **strongroom-http:** token revocation by the client (RFC 7009) ([3f6c112](https://github.com/seuros/strongroom/commit/3f6c112c65507364660430fdb373b6b815e6d2d4))
* **strongroom:** a typed client for the public listener ([3f6c112](https://github.com/seuros/strongroom/commit/3f6c112c65507364660430fdb373b6b815e6d2d4))
* **strongroom:** CORS on the OAuth endpoints a client calls itself ([3f6c112](https://github.com/seuros/strongroom/commit/3f6c112c65507364660430fdb373b6b815e6d2d4))

## [0.16.0](https://github.com/seuros/strongroom/compare/v0.15.0...v0.16.0) (2026-12-13)


### Features

* **strongroom-http:** rama 0.5 graceful scopes; TLS back on the ring provider ([58f7ec3](https://github.com/seuros/strongroom/commit/58f7ec381d36af4d3cd55a2cab4815a408bc65e4))

## [0.15.0](https://github.com/seuros/strongroom/compare/v0.14.0...v0.15.0) (2026-12-13)


### Features

* **strongroom-core:** clients admitted from a metadata document ([7d81594](https://github.com/seuros/strongroom/commit/7d815948d460bfd45ab68b01e0e7be1b9b0cd231))
* **strongroom-http:** fetch client metadata documents and accept their URLs as client IDs ([6fd482f](https://github.com/seuros/strongroom/commit/6fd482fdbb9ee2c498054e621527b1d2c9d7d934))
* **strongroom:** advertise client ID metadata documents in discovery ([d1652fc](https://github.com/seuros/strongroom/commit/d1652fc23fb30378e388625002e47bb77551383c))
* **strongroom:** rules for URL-form client identifiers and their metadata documents ([1ed412c](https://github.com/seuros/strongroom/commit/1ed412cef1dbc80aabad0dbfe8b5ce22ca21a23d))

## [0.14.0](https://github.com/seuros/strongroom/compare/v0.13.0...v0.14.0) (2026-12-12)


### Features

* support opt-in username registration for account namespaces ([dcb2f59](https://github.com/seuros/strongroom/commit/dcb2f59811f59977c7a85e6adc375c0500f8898f))

## [0.13.0](https://github.com/seuros/strongroom/compare/v0.12.0...v0.13.0) (2026-12-11)


### Features

* **strongroom-core:** registration without a password; recovery sets the first one ([ca52b02](https://github.com/seuros/strongroom/commit/ca52b025d27cb9f14a5d89d60dce6582415c91e2))
* **strongroom:** Registration.password is optional ([4fd5e25](https://github.com/seuros/strongroom/commit/4fd5e25acf417d24377df68cc3dcb486fd51d11c))


### Bug Fixes

* **release:** install cmake for the aws-lc-sys build in the native gem containers ([27618d2](https://github.com/seuros/strongroom/commit/27618d2cd1f5d6756901992a17579eb2069344c4))
* **strongroom-core:** a first password by recovery only for the registered identity ([771f646](https://github.com/seuros/strongroom/commit/771f64650b2b787d5597f7628ab800e0bd74c7c9))
* **strongroom-http:** allow the deprecated rustls ring provider in the OIDC key test server ([b9494e5](https://github.com/seuros/strongroom/commit/b9494e549718cacac24184d70cdfc6c4cb348849))
* **strongroom-http:** TLS on the aws-lc provider; rustls 0.23.48 deprecates ring's for lacking post-quantum ([c05ec3b](https://github.com/seuros/strongroom/commit/c05ec3b5213e1672373006ac19d1a4b9ae9d4105))

## [0.12.0](https://github.com/seuros/strongroom/compare/v0.11.0...v0.12.0) (2026-12-10)


### Features

* **strongroomd:** allow https://*.&lt;domain&gt; browser origins ([5feba3c](https://github.com/seuros/strongroom/commit/5feba3c6a9c5d0bcef9dc82f4f4710345c7fe76b))

## [0.11.0](https://github.com/seuros/strongroom/compare/v0.10.0...v0.11.0) (2026-12-08)


### Features

* **strongroomd:** strongroom-admin factors list, reset-mfa and revoke ([fbaf1ae](https://github.com/seuros/strongroom/commit/fbaf1ae78e1762ee1ea67b041806f32216a9599b))


### Bug Fixes

* **strongroom-core:** accept only e = 65537 on RS256 keys; prune MFA lockouts idle for a day ([3a903ea](https://github.com/seuros/strongroom/commit/3a903ea3d7a94f35b5013739e1a3df6a200bfb80))
* **strongroom-core:** revoking a passkey ends the sessions it answered MFA for; cancel waiting challenges ([4ca46b2](https://github.com/seuros/strongroom/commit/4ca46b252cf706c2103827787cad366fe88d29fd))

## [0.10.0](https://github.com/seuros/strongroom/compare/v0.9.0...v0.10.0) (2026-12-04)


### Features

* **strongroom-core:** OpenID Connect relying party for Google, Entra and standard issuers ([a065f3d](https://github.com/seuros/strongroom/commit/a065f3da28bab7ae4161d1e2472ba304b6edaebd))
* **strongroom-core:** TOTP second factor with recovery codes and escalating lockout ([3af58b2](https://github.com/seuros/strongroom/commit/3af58b2ec3d3ba3b0164bfdee1a42040ce0e631d))
* **strongroom-core:** WebAuthn passkeys for passwordless login and as a second factor ([81f8e71](https://github.com/seuros/strongroom/commit/81f8e71cca51423a3285e48f9d60fbfb9cda5c61))


### Bug Fixes

* **strongroom-core:** spend step-up proofs even when the guarded change refuses ([3786b5e](https://github.com/seuros/strongroom/commit/3786b5e0ca60317b1d3091d70fbd2a89d1b637e7))

## [0.9.0](https://github.com/seuros/strongroom/compare/v0.8.0...v0.9.0) (2026-12-04)


### Features

* delegated grants and personal access tokens (migration 013) ([9811a2f](https://github.com/seuros/strongroom/commit/9811a2f73eecd523e3144bf1891f95c3b4b4798c))
* **strongroom-http:** delegation and personal-token service routes ([4937a18](https://github.com/seuros/strongroom/commit/4937a1844a79064a6dd00463df530c0f4cf34ae5))
* **strongroom:** client SDK: shared delegation rules, service client, OAuth 2.1 adapter, JWKS verification, rama helpers ([8bf6e41](https://github.com/seuros/strongroom/commit/8bf6e41aab68f35b6ecbb7155fb13c91befcab69))
* **strongroomd:** delegation-client admin command, delegation retention in the sweeper ([5a76322](https://github.com/seuros/strongroom/commit/5a763225240da6a19ea14de61bef557faddaec31))

## [0.8.0](https://github.com/seuros/strongroom/compare/v0.7.1...v0.8.0) (2026-12-03)


### Features

* verify and upgrade imported hmac_sha256$v1 password records ([a64e872](https://github.com/seuros/strongroom/commit/a64e872091f3dded98b86376de437ec3b2b8b48d))

## [0.7.1](https://github.com/seuros/strongroom/compare/v0.7.0...v0.7.1) (2026-11-30)


### Bug Fixes

* **deps:** bump url to 2.5.9 (RUSTSEC-2026-0592) ([#11](https://github.com/seuros/strongroom/issues/11)) ([de53153](https://github.com/seuros/strongroom/commit/de53153bc74b2fb2c346e7c54f65b3bea9effd4a))

## [0.7.0](https://github.com/seuros/strongroom/compare/v0.6.0...v0.7.0) (2026-11-08)


### Features

* Client#audience_token relays a session to the kernel's token route; token issuers may be any URI ([670dc51](https://github.com/seuros/strongroom/commit/670dc51b289c79f907214213a88f5fae85bb3bdf))

## [0.6.0](https://github.com/seuros/strongroom/compare/v0.5.0...v0.6.0) (2026-11-07)


### Features

* database circuit breaker and per-org login slots ([254b34f](https://github.com/seuros/strongroom/commit/254b34f7d31f039545eb30dd25252377cb57718c))

## [0.5.0](https://github.com/seuros/strongroom/compare/v0.4.0...v0.5.0) (2026-11-07)


### Features

* estimate distinct identities refused a login per minute ([938d83e](https://github.com/seuros/strongroom/commit/938d83e9bb45716b33dca763983184dc50abb209))
* mint short-lived EdDSA audience tokens from a live session and publish their key set ([b0a2a4e](https://github.com/seuros/strongroom/commit/b0a2a4e9e11b01d945f79398520cabe6e45d691a))

## [0.4.0](https://github.com/seuros/strongroom/compare/v0.3.0...v0.4.0) (2026-10-26)


### Features

* add account suspension and session revocation, service imports with conditional password replacement and in-daemon pruning; recover only verified identities ([be52bd1](https://github.com/seuros/strongroom/commit/be52bd1654b9f104aa8e82eb2129d0751a62f3d1))

## [0.3.0](https://github.com/seuros/strongroom/compare/v0.2.0...v0.3.0) (2026-10-25)


### Features

* add password recovery links and self-service password change ([b4f9160](https://github.com/seuros/strongroom/commit/b4f9160b352fb0122086c57a56c701ddb29b461a))


### Bug Fixes

* refuse a verify_limits client store too small for what its breaker admits ([1f2eb11](https://github.com/seuros/strongroom/commit/1f2eb116282ec25791700ec94543ac1b2556bf11))

## [0.2.0](https://github.com/seuros/strongroom/compare/v0.1.1...v0.2.0) (2026-10-25)


### Features

* add self-service registration, email verification links, an unverified-login grace policy and an event feed ([b39e976](https://github.com/seuros/strongroom/commit/b39e976600085752350b333a3c82a00e4a0493bf))


### Bug Fixes

* let strongroomd stop on SIGTERM after its log reader goes away ([94fd17e](https://github.com/seuros/strongroom/commit/94fd17e9fd6383632831795a8e536da3485fe73f))

## [0.1.1](https://github.com/seuros/strongroom/compare/v0.1.0...v0.1.1) (2026-10-24)


### Bug Fixes

* let strongroom-admin replace an imported password so resets and changes reach the kernel ([e5f7990](https://github.com/seuros/strongroom/commit/e5f799022f3358f31efde1d3019972346e95e331))

## Changelog
