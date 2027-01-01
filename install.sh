#!/bin/sh
# Install cops from a GitHub release.
#
#   curl --proto '=https' --tlsv1.2 -fsSL https://raw.githubusercontent.com/sgnd/cops/main/install.sh | sh
#
# Installs to ~/.local/bin, or to COPS_INSTALL_DIR=/some/dir: it is made if
# missing, and the script stops if it cannot write there (it never puts cops
# somewhere else). Installs the newest release, or COPS_VERSION=v1.0.0.
#
# The archive is installed only when its SHA-256 matches the line for it in
# the release's checksums.txt. checksums.txt comes from the same release, so
# this catches a broken download, not a replaced release. To check that an
# archive was built by the release workflow of this repository, run the
# `gh attestation verify` line the script prints at the end.
set -eu

REPO="sgnd/cops"

os=$(uname -s | tr '[:upper:]' '[:lower:]')
case "$os" in
  linux | darwin) ;;
  mingw* | msys* | cygwin*)
    echo "This installer is for Linux and macOS. On Windows, download" >&2
    echo "cops_windows_amd64.zip from https://github.com/$REPO/releases and put cops.exe in a folder on your PATH," >&2
    echo "or run this line inside WSL." >&2
    exit 1 ;;
  *) echo "cops has releases for Linux, macOS and Windows; there is none for $os." >&2; exit 1 ;;
esac

case "$(uname -m)" in
  x86_64 | amd64) arch=amd64 ;;
  arm64 | aarch64) arch=arm64 ;;
  *) echo "There is no cops release for this CPU ($(uname -m)): amd64 and arm64 only." >&2; exit 1 ;;
esac
for tool in curl tar; do
  command -v "$tool" >/dev/null 2>&1 || { echo "The installer needs $tool. Install it, then run the line again." >&2; exit 1; }
done

# Where cops goes, checked before anything is downloaded.
dir="${COPS_INSTALL_DIR:-$HOME/.local/bin}"
mkdir -p "$dir" 2>/dev/null || true
if [ ! -d "$dir" ] || [ ! -w "$dir" ]; then
  echo "$dir is not a folder you can write to; nothing was installed." >&2
  echo "Choose another folder with COPS_INSTALL_DIR=DIR." >&2
  exit 1
fi

file="cops_${os}_${arch}.tar.gz"
base="https://github.com/$REPO/releases/latest/download"
# v: the version asked for; empty: the newest release
v=
if [ -n "${COPS_VERSION:-}" ]; then
  case "$COPS_VERSION" in
    *[!A-Za-z0-9.+-]* | *..* | .* | -*)
      echo "COPS_VERSION=$COPS_VERSION is not a cops version. Write it as v1.0.0; see https://github.com/$REPO/releases" >&2
      exit 1 ;;
    v*) v=$COPS_VERSION ;;
    *) v=v$COPS_VERSION ;;
  esac
  base="https://github.com/$REPO/releases/download/$v"
fi
tmp=$(mktemp -d "${TMPDIR:-/tmp}/cops-install.XXXXXX")
trap 'rm -rf "$tmp"' EXIT

# fetch URL FILE [OPTION...]: download over HTTPS only, redirects included,
# with more options for curl
fetch() {
  url=$1 to=$2
  shift 2
  curl --proto '=https' --proto-redir '=https' --tlsv1.2 -fsSL "$@" -o "$to" "$url"
}

# latest_prerelease_tag: the tag_name of the newest release from the API
# (newest first, prereleases included), or empty when the API cannot be
# reached or names none. Used only when there is no full release yet.
latest_prerelease_tag() {
  api="https://api.github.com/repos/$REPO/releases?per_page=1"
  if [ -n "${GITHUB_TOKEN:-}" ]; then
    curl --proto '=https' --proto-redir '=https' --tlsv1.2 -fsSL \
      -H "Accept: application/vnd.github+json" \
      -H "Authorization: Bearer $GITHUB_TOKEN" \
      "$api" >"$tmp/releases.json" 2>/dev/null || return 0
  else
    curl --proto '=https' --proto-redir '=https' --tlsv1.2 -fsSL \
      -H "Accept: application/vnd.github+json" \
      "$api" >"$tmp/releases.json" 2>/dev/null || return 0
  fi
  tr -d '\r' <"$tmp/releases.json" \
    | grep -o '"tag_name"[[:space:]]*:[[:space:]]*"[^"]*"' \
    | head -n1 \
    | sed 's/.*"\([^"]*\)"$/\1/'
}

# get URL FILE: download, or say in words why not
get() {
  if fetch "$1" "$2"; then return 0; fi
  if [ -n "$v" ]; then
    echo "Could not download $1. Is there a cops $v with a file for $os $arch? See https://github.com/$REPO/releases" >&2
  else
    echo "Could not download $1. There may be no full release yet (for a prerelease set COPS_VERSION=vX.Y.Z-rc.N), or check the internet connection (and HTTPS_PROXY) and run the line again." >&2
  fi
  exit 1
}

# sha256_of FILE: the SHA-256 of FILE, in hex
sha256_of() {
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum "$1" | cut -d' ' -f1
  else
    shasum -a 256 "$1" | cut -d' ' -f1
  fi
}

echo "Downloading $file ..."
# With no COPS_VERSION, releases/latest/download serves the newest full
# release. Until v1.0.0 there is none, so that very address answers 404: only
# then fall back to the newest prerelease named by the API. If the API names no
# tag, base stays as it was and get() prints its helpful error. When there is a
# full release, GitHub sends the fetch on to releases/download/TAG first, so a
# 404 there means that release has no such file. Any other failure, such as a
# dropped line or a 404 of the host that serves the files, says nothing about
# the releases and stops the script; curl has then said why on stderr.
if [ -z "$v" ]; then
  if ! answer=$(fetch "$base/$file" "$tmp/$file" -w '%{http_code} %{url_effective}'); then
    case "$answer" in
      "404 "*/releases/download/*)
        echo "The newest release has no $file; nothing was installed. See https://github.com/$REPO/releases" >&2
        exit 1 ;;
      "404 $base/$file")
        tag=$(latest_prerelease_tag)
        if [ -n "$tag" ]; then
          echo "No stable release yet, installing $tag, a release candidate." >&2
          base="https://github.com/$REPO/releases/download/$tag"
        fi
        get "$base/$file" "$tmp/$file" ;;
      *)
        echo "The download of $base/$file failed (HTTP status ${answer%% *}; 000 means no answer); nothing was installed." >&2
        echo "Check the internet connection (and HTTPS_PROXY), then run the line again." >&2
        exit 1 ;;
    esac
  fi
else
  get "$base/$file" "$tmp/$file"
fi
get "$base/checksums.txt" "$tmp/checksums.txt"

echo "Checking the SHA-256 against checksums.txt ..."
expected=$(tr -d '\r' <"$tmp/checksums.txt" | awk -v f="$file" '$2 == f || $2 == "*" f { print $1; exit }')
actual=$(sha256_of "$tmp/$file")
if [ -z "$expected" ]; then
  echo "checksums.txt of this release has no line for $file; nothing was installed." >&2
  exit 1
fi
if [ "$expected" != "$actual" ]; then
  echo "The download does not match checksums.txt of its release; nothing was installed." >&2
  echo "Run the line again; if it happens again, report it privately at https://github.com/$REPO/security" >&2
  exit 1
fi

# --no-same-owner: tar would otherwise give the file the owner it had on the
# build machine when run as root.
tar --no-same-owner -xzf "$tmp/$file" -C "$tmp"
if [ ! -f "$tmp/cops" ]; then
  echo "$file holds no cops program; nothing was installed." >&2
  exit 1
fi

# Copy it into the folder under a temporary name, then rename it over the
# old one: a rename never writes into a cops that is running (macOS stops a
# program whose file is changed in place), and nobody runs a half-copied one.
new="$dir/.cops.new.$$"
trap 'rm -rf "$tmp"; rm -f "$new"' EXIT
cp "$tmp/cops" "$new"
chmod 755 "$new"
mv -f "$new" "$dir/cops"

echo "Installed: $dir/cops"
case ":$PATH:" in
  *":$dir:"*) ;;
  *)
    echo
    echo "Your terminal does not look in $dir yet. Run this line now,"
    echo "and add it to your shell's startup file (~/.zshrc, ~/.bashrc) so it stays:"
    echo
    echo "  export PATH=\"$dir:\$PATH\""
    ;;
esac

echo
echo "To check that $file was built by the release workflow of $REPO"
echo "(needs the GitHub CLI, gh):"
echo "  curl --proto '=https' --tlsv1.2 -fsSLO $base/$file"
echo "  gh attestation verify $file --repo $REPO --signer-workflow $REPO/.github/workflows/release.yml"
echo
echo "Next: cops version, then cops update --data, then cops blue check in a folder you want to check."
