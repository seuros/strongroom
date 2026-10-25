# strongroomd — prebuilt daemon binaries

Prebuilt [`strongroomd`](https://github.com/seuros/strongroom), a Postgres-first
authentication kernel that acts as your application's security coprocessor, and
its `strongroom-admin` operator CLI. For the Rails adapter, see
[`strongroom-rails`](https://rubygems.org/gems/strongroom-rails); it carries no
binary and does not depend on this gem.

> **Status: pre-production.** Strongroom has not been audited and is not approved
> for production traffic or real credential imports.

```ruby
gem "strongroomd"
```

```sh
bundle exec strongroom-admin migrate
bundle exec strongroomd
```

## Platforms

Platform gems exist for `x86_64-linux-gnu`, `aarch64-linux-gnu` and
`arm64-darwin`; elsewhere, the platformless gem runs an explicitly configured
binary (`STRONGROOM_BINARY`, `STRONGROOM_ADMIN_BINARY`).
Each carries `vendor/<platform>/bin/strongroomd`, `strongroom-admin` and a
`manifest.json` with the version, platform and SHA-256 of each binary. Both
launchers refuse a binary whose digest, version or platform does not match.

If `Gemfile.lock` lists only the `ruby` platform, add the deployment's, for
example `bundle lock --add-platform x86_64-linux-gnu`.

## Your own build

The platformless (`ruby`) gem carries only the launchers. Point them at a build
of your own with `STRONGROOM_BINARY` and `STRONGROOM_ADMIN_BINARY`; each must
report exactly this gem's version (`strongroomd --version`). There is no PATH
lookup and no download.

`Strongroomd::Binary.path("strongroomd")` returns the verified path, for process
supervisors.

## Versions

This gem shares its version with the Rust crates (`cargo install strongroomd`)
and is released from the same `v<version>` tag.

## Development

```sh
bundle exec rake test
rake gem:ruby      # pkg/strongroomd-<version>.gem, launchers only
rake gem:native    # pkg/strongroomd-<version>-<platform>.gem for this host (needs Rust)
rake gems:push     # pull the v<version> GitHub release, verify it, push every gem to RubyGems
```
