#!/bin/sh
# Installs a built strongroomd platform gem with no Rust in reach, then runs both
# bundled executables through the gem's launchers and checks the manifest guard.
set -eu
gem install --local --no-document --ignore-dependencies "$1"
dir="$(ruby -e 'print Gem::Specification.find_by_name("strongroomd").full_gem_path')"
version="$(ruby -I "$dir/lib" -rstrongroomd -e 'print Strongroomd::VERSION')"
cd "${TMPDIR:-/tmp}"
for name in strongroomd strongroom-admin; do
  reported="$(ruby -I "$dir/lib" "$dir/exe/$name" --version)"
  test "$reported" = "$name $version" || { echo "$name reported '$reported'"; exit 1; }
  ruby -I "$dir/lib" "$dir/exe/$name" --help >/dev/null
  echo "$name $version runs from $(ruby -I "$dir/lib" -rstrongroomd -e "print Strongroomd::Binary.path('$name')")"
done
# A wrong-version override is refused, never run.
if STRONGROOM_BINARY=/bin/sh ruby -I "$dir/lib" "$dir/exe/strongroomd" --version 2>/dev/null; then
  echo "STRONGROOM_BINARY override was not version-checked"
  exit 1
fi
echo "smoke ok: $(basename "$1")"
