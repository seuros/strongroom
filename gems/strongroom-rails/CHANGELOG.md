# Changelog

## [0.15.0](https://github.com/seuros/strongroom/compare/strongroom-rails-v0.14.0...strongroom-rails-v0.15.0) (2027-01-01)


### ⚠ BREAKING CHANGES

* **rails:** ActiveSupport::Cache::FileStore is no longer a verified consent-transaction backend: concurrent deletes of one entry succeed for several callers on APFS, so a transaction could be consumed more than once. Rails 8.1.4, pg 1.7.1, padded_cell 0.6.1 and minitest 6.1 are now the minimum.

### Features

* **rails:** aaguid and model on Strongroom::Passkey ([9bbdbfa](https://github.com/seuros/strongroom/commit/9bbdbfafd76fefa4ab4aab94c3ecd07be6d5a310))
* **rails:** devices, and raise the dependency floors ([73ca447](https://github.com/seuros/strongroom/commit/73ca4478823379b6daaa0a11ea6bebc3ec80b917))
* **rails:** second_factor_only passkey registration and passkeys(user_id:) ([8fae2e6](https://github.com/seuros/strongroom/commit/8fae2e64ebcf8962c4494d1d75174e53056ab92f))


### Bug Fixes

* refuse control characters in a model name, and read older passkey listings ([65038b5](https://github.com/seuros/strongroom/commit/65038b55a0da3cd7ba9c7c49aab72438b3f43387))

## [0.14.0](https://github.com/seuros/strongroom/compare/strongroom-rails-v0.13.0...strongroom-rails-v0.14.0) (2026-12-26)


### Features

* **auth:** manage OIDC and GitHub/Discord sign-in with app-owned callbacks ([dbe636b](https://github.com/seuros/strongroom/commit/dbe636bf248c48d62c624bc4a4ac9df8e5ffccfd))
* **auth:** merge managed federated login and drop migration filename check ([a121f16](https://github.com/seuros/strongroom/commit/a121f1651773d462f41d929430693c3b6df5e000))

## [0.13.0](https://github.com/seuros/strongroom/compare/strongroom-rails-v0.12.0...strongroom-rails-v0.13.0) (2026-12-14)


### Features

* **strongroom-rails:** response_mode, token and grant revocation, CORS, sessions, username change and account closure ([a7ec4ff](https://github.com/seuros/strongroom/commit/a7ec4ff87371ec61543008712657bf849d9abe4e))

## [0.12.0](https://github.com/seuros/strongroom/compare/strongroom-rails-v0.11.0...strongroom-rails-v0.12.0) (2026-12-13)


### Features

* **strongroom-rails:** clients named by a metadata document ([855ee41](https://github.com/seuros/strongroom/commit/855ee4174604e009a0b67e06ab7df0dafdac2a06))

## [0.11.0](https://github.com/seuros/strongroom/compare/strongroom-rails-v0.10.0...strongroom-rails-v0.11.0) (2026-12-12)


### Features

* support opt-in username registration for account namespaces ([dcb2f59](https://github.com/seuros/strongroom/commit/dcb2f59811f59977c7a85e6adc375c0500f8898f))

## [0.10.0](https://github.com/seuros/strongroom/compare/strongroom-rails-v0.9.0...strongroom-rails-v0.10.0) (2026-12-11)


### Features

* **strongroom-rails:** register without a password by leaving password: out ([f5ed593](https://github.com/seuros/strongroom/commit/f5ed5939fab9e631aaf22c36a940e9423154bb3c))


### Bug Fixes

* **strongroom-core:** a first password by recovery only for the registered identity ([771f646](https://github.com/seuros/strongroom/commit/771f64650b2b787d5597f7628ab800e0bd74c7c9))

## [0.9.0](https://github.com/seuros/strongroom/compare/strongroom-rails-v0.8.0...strongroom-rails-v0.9.0) (2026-12-08)


### ⚠ BREAKING CHANGES

* **strongroom-rails:** finish_passkey_registration returns a Strongroom::PasskeyRegistration (credential_id, recovery_codes) instead of the raw response Hash, and the passkey begin methods return frozen Hashes.

### Features

* **strongroom-rails:** TOTP enrollment, passkey step-up and Rails helpers for MFA, OIDC and passkeys ([b61329e](https://github.com/seuros/strongroom/commit/b61329e2bd63e97b8b278e993b8a3375d9871e69))


### Bug Fixes

* **strongroom-rails:** accept any kernel event type in the feed; redact MfaRequired in JSON ([efdc223](https://github.com/seuros/strongroom/commit/efdc223bd09316804e23219f606ab898731e87de))
* **strongroom-rails:** filter the MFA challenge from request logs; document the recovery-code rule ([4742e2b](https://github.com/seuros/strongroom/commit/4742e2b43498886859775d56a75bd1a4c87224f3))

## [0.8.0](https://github.com/seuros/strongroom/compare/strongroom-rails-v0.7.0...strongroom-rails-v0.8.0) (2026-12-04)


### Features

* **strongroom-core:** OpenID Connect relying party for Google, Entra and standard issuers ([a065f3d](https://github.com/seuros/strongroom/commit/a065f3da28bab7ae4161d1e2472ba304b6edaebd))
* **strongroom-core:** TOTP second factor with recovery codes and escalating lockout ([3af58b2](https://github.com/seuros/strongroom/commit/3af58b2ec3d3ba3b0164bfdee1a42040ce0e631d))
* **strongroom-core:** WebAuthn passkeys for passwordless login and as a second factor ([81f8e71](https://github.com/seuros/strongroom/commit/81f8e71cca51423a3285e48f9d60fbfb9cda5c61))


### Bug Fixes

* **strongroom-rails:** neutral example host in the delegation docs ([370110f](https://github.com/seuros/strongroom/commit/370110ffbe5d7912af29b094c47399fcfc8b9c91))

## [0.7.0](https://github.com/seuros/strongroom/compare/strongroom-rails-v0.6.0...strongroom-rails-v0.7.0) (2026-12-04)


### Features

* **strongroom-rails:** Strongroom::Delegation: OAuth 2.1 adapter, route-bound bearer guard, atomic consent stores, settings helpers ([13bb56a](https://github.com/seuros/strongroom/commit/13bb56a95623697d995e7b6459719ffed0f914c2))

## [0.6.0](https://github.com/seuros/strongroom/compare/strongroom-rails-v0.5.1...strongroom-rails-v0.6.0) (2026-11-30)


### Features

* **strongroom-rails:** accept a lambda for Account model: so building the registry loads no model at boot ([#10](https://github.com/seuros/strongroom/issues/10)) ([99a71c4](https://github.com/seuros/strongroom/commit/99a71c428c5b142eeaccb60c205c67f961ef9a64))

## [0.5.1](https://github.com/seuros/strongroom/compare/strongroom-rails-v0.5.0...strongroom-rails-v0.5.1) (2026-11-08)


### Bug Fixes

* **strongroom-rails:** raise InvalidCrossOriginRequest where Rails deprecates InvalidAuthenticityToken ([#8](https://github.com/seuros/strongroom/issues/8)) ([626015d](https://github.com/seuros/strongroom/commit/626015d484b05767f41129b1600e317631b4c130))

## [0.5.0](https://github.com/seuros/strongroom/compare/strongroom-rails-v0.4.0...strongroom-rails-v0.5.0) (2026-11-08)


### Features

* Client#audience_token relays a session to the kernel's token route; token issuers may be any URI ([670dc51](https://github.com/seuros/strongroom/commit/670dc51b289c79f907214213a88f5fae85bb3bdf))

## [0.4.0](https://github.com/seuros/strongroom/compare/strongroom-rails-v0.3.0...strongroom-rails-v0.4.0) (2026-10-26)


### Features

* add account suspension and session revocation, service imports with conditional password replacement and in-daemon pruning; recover only verified identities ([be52bd1](https://github.com/seuros/strongroom/commit/be52bd1654b9f104aa8e82eb2129d0751a62f3d1))

## [0.3.0](https://github.com/seuros/strongroom/compare/strongroom-rails-v0.2.0...strongroom-rails-v0.3.0) (2026-10-25)


### Features

* add password recovery links and self-service password change ([b4f9160](https://github.com/seuros/strongroom/commit/b4f9160b352fb0122086c57a56c701ddb29b461a))

## [0.2.0](https://github.com/seuros/strongroom/compare/strongroom-rails-v0.1.0...strongroom-rails/v0.2.0) (2026-10-25)


### Features

* add self-service registration, email verification links, an unverified-login grace policy and an event feed ([b39e976](https://github.com/seuros/strongroom/commit/b39e976600085752350b333a3c82a00e4a0493bf))

## Changelog
