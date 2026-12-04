# Changelog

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
