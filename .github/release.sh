#!/usr/bin/env bash
# Prepares a release from the checked-out commit:  .github/release.sh v0.2.0 OUTPUT_FOLDER
# Writes threatsieve-0.2.0.tar.gz, SHA256SUMS and notes.md. Stops if the tag, the version in the code and the
# changelog do not agree. The archive depends only on the commit, so anyone can make the same one from the tag.
set -euo pipefail
cd "$(dirname "$0")/.."
tag="${1:?tag}"; out="${2:?output folder}"
version="${tag#v}"; name="threatsieve-$version"

die() { echo "release: $*" >&2; exit 1; }
[[ $tag =~ ^v[0-9]+\.[0-9]+\.[0-9]+$ ]] || die "'$tag' is not a tag like v1.2.3"
grep -qxF "__version__ = \"$version\"" threatsieve/__init__.py || die "threatsieve/__init__.py has another version than $tag"

mkdir -p "$out"
awk -v head="## [$version] - " 'index($0, head) == 1 { on = 1; next } on && (/^## / || /^\[[0-9]/) { exit } on' CHANGELOG.md \
  | sed -E "s#\]\(([A-Za-z][A-Za-z0-9_./-]*\.md)\)#](https://github.com/LokeshAcharya/threatsieve/blob/$tag/\1)#g" \
  | sed -E ':a;N;$!ba;s/\n  ([^ ])/ \1/g' >"$out/notes.md"  # GitHub shows every line break in release notes
grep -q '[^[:space:]]' "$out/notes.md" || die "CHANGELOG.md has no section for $version"

git archive --format=tar --prefix="$name/" HEAD | gzip -n9 >"$out/$name.tar.gz"
( cd "$out" && sha256sum "$name.tar.gz" >SHA256SUMS )

cat >>"$out/notes.md" <<EOF

### Check the download

\`\`\`
sha256sum -c SHA256SUMS
tar -xzf $name.tar.gz && cd $name
./threatsieve.sh demo     # made-up data, port 8801
./threatsieve.sh          # the real thing, port 8800
\`\`\`
EOF
