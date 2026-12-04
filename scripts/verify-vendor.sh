#!/bin/sh
# Check that vendor/ holds exactly what npm publishes for each pinned library.
# Downloads the package from the npm registry, checks it against the
# registry's own integrity hash, and compares the vendored file byte for byte.
set -eu

check() {
  name=$1 version=$2 integrity=$3 inner=$4 vendored=$5
  tmp=$(mktemp -d)
  trap 'rm -rf "$tmp"' EXIT
  curl -sSfL -o "$tmp/pkg.tgz" "https://registry.npmjs.org/$name/-/$name-$version.tgz"
  actual="sha512-$(openssl dgst -sha512 -binary "$tmp/pkg.tgz" | base64 | tr -d '\n')"
  if [ "$actual" != "$integrity" ]; then
    echo "FAIL $name@$version: npm tarball integrity mismatch"; exit 1
  fi
  tar -xzf "$tmp/pkg.tgz" -C "$tmp"
  if cmp -s "$tmp/package/$inner" "$vendored"; then
    echo "OK   $name@$version  $vendored"
  else
    echo "FAIL $name@$version: $vendored differs from the published $inner"; exit 1
  fi
  rm -rf "$tmp"; trap - EXIT
}

# name, version, npm integrity (from `npm view NAME@VERSION dist.integrity`), file in package, vendored copy
check markdown-it 15.0.3 \
  'sha512-+Az7Ojz3iRGu8KYMvJ6xVhvrxP3eE+vEtJX75Ow88XBpcQNV/0lGX5ZynIIBftREo4DC2jsveAMDaeltmm8QvQ==' \
  dist/browser/markdown-it.umd.min.js \
  vendor/markdown-it-15.0.3/markdown-it.umd.min.js
