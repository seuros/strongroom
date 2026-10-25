#!/bin/sh
# Attaches freshly built gems to an existing tag's GitHub release, creating the
# release when the tag has none. A gem already attached must match byte for
# byte; SHA256SUMS is rewritten over every attached gem. Needs GH_TOKEN, GH_REPO.
#   sh tools/attach_release.sh v0.2.0 built/
set -eu
tag="$1"
built="$2"

case "$tag" in
  strongroom-rails-v*) gem=strongroom-rails version="${tag#strongroom-rails-v}" expected=1 latest=false ;;
  v*) gem=strongroomd version="${tag#v}" expected=4 latest= ;;
  *) echo "unknown release tag: $tag" >&2; exit 1 ;;
esac

for path in "$built"/*.gem; do
  case "$(basename "$path")" in
    "$gem-$version.gem" | "$gem-$version-"*.gem) ;;
    *) echo "$(basename "$path") does not belong to $tag" >&2; exit 1 ;;
  esac
done

work="$(mktemp -d)"
mkdir "$work/existing" "$work/combined"
if gh release view "$tag" --json tagName >/dev/null 2>&1; then
  if gh release view "$tag" --json assets --jq '.assets[].name' | grep -q '\.gem$'; then
    gh release download "$tag" --dir "$work/existing" --pattern '*.gem'
  fi
else
  gh release create "$tag" --verify-tag --title "$tag" --notes "Release $tag." ${latest:+--latest="$latest"}
fi

for path in "$built"/*.gem; do
  name="$(basename "$path")"
  if [ -f "$work/existing/$name" ]; then
    cmp "$path" "$work/existing/$name"
  else
    gh release upload "$tag" "$path"
  fi
  cp "$path" "$work/combined/"
done
for path in "$work/existing"/*.gem; do
  if [ -f "$path" ] && [ ! -f "$work/combined/$(basename "$path")" ]; then
    cp "$path" "$work/combined/"
  fi
done

count="$(find "$work/combined" -name '*.gem' | wc -l | tr -d ' ')"
if [ "$count" -ne "$expected" ]; then
  echo "$tag carries $count gems, expected $expected" >&2
  exit 1
fi
(cd "$work/combined" && sha256sum -- *.gem > SHA256SUMS && cat SHA256SUMS)
gh release upload "$tag" "$work/combined/SHA256SUMS" --clobber
