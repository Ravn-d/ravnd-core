#!/usr/bin/env bash
set -euo pipefail

dist="$1"
site="$2"
url="https://packages.ravnd.ai"

rm -rf "$site"
mkdir -p "$site/rpm" "$site/deb/pool"

cp "$dist"/*.rpm "$site/rpm/"
createrepo_c --quiet "$site/rpm"

cp "$dist"/*.deb "$site/deb/pool/"
(
        cd "$site/deb"
        for arch in amd64 arm64; do
                mkdir -p "dists/stable/main/binary-$arch"
                apt-ftparchive --arch "$arch" packages pool > "dists/stable/main/binary-$arch/Packages"
                gzip -k "dists/stable/main/binary-$arch/Packages"
        done
        apt-ftparchive \
                -o APT::FTPArchive::Release::Origin=ravnd \
                -o APT::FTPArchive::Release::Label=ravnd \
                -o APT::FTPArchive::Release::Suite=stable \
                -o APT::FTPArchive::Release::Codename=stable \
                -o APT::FTPArchive::Release::Architectures="amd64 arm64" \
                -o APT::FTPArchive::Release::Components=main \
                release dists/stable > Release.tmp
        mv Release.tmp dists/stable/Release
)
key="${RAVND_SIGNING_KEY_ID:-}"
  if [ -n "$key" ]; then
          sign() {
                  gpg --batch --yes --pinentry-mode loopback --passphrase-fd 0 --local-user "$key" "$@" <<<"${RAVND_SIGNING_PASSPHRASE:-}"
          }
          sign --armor --detach-sign --output "$site/rpm/repodata/repomd.xml.asc" "$site/rpm/repodata/repomd.xml"
          sign --armor --detach-sign --output "$site/deb/dists/stable/Release.gpg" "$site/deb/dists/stable/Release"
          sign --clearsign --output "$site/deb/dists/stable/InRelease" "$site/deb/dists/stable/Release"
  else
          echo "RAVND_SIGNING_KEY_ID is not set: the repository indexes are NOT signed." >&2
  fi

cp packaging/ravnd-packages.asc "$site/ravnd-packages.asc"
cat > "$site/ravnd.repo" <<EOF
[ravnd]
name=ravnd
baseurl=$url/rpm
enabled=1
gpgcheck=1
repo_gpgcheck=1
gpgkey=$url/ravnd-packages.asc
EOF
printf 'packages.ravnd.ai\n' > "$site/CNAME"
touch "$site/.nojekyll"
