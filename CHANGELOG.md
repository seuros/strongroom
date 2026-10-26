# Changelog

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
