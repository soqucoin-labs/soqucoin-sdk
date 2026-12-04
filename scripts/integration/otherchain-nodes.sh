#!/usr/bin/env bash
# otherchain-nodes.sh: downloads the official Linux x86_64 releases that the
# other chain's regtest cases run against (Bitcoin Core 32.1, Litecoin Core
# 0.21.5.8, Dogecoin Core 1.14.9), checks each tarball against its release's
# SHA256SUMS and the OpenPGP signatures on that file, unpacks it, and prints
# BITCOIND=, LITECOIND= and DOGECOIND= lines naming the daemons.
#
#   scripts/integration/otherchain-nodes.sh <directory> >> "$GITHUB_ENV"
#
# A signature counts only when gpg reports it valid (VALIDSIG) and the primary
# fingerprint of the key that made it is pinned below; every pinned key must
# have signed. The keys are imported from the projects' own repositories at
# the refs below, but the pin, not the source, is what is trusted: a key that
# is not pinned proves nothing. A key whose expiry has passed since it signed
# still made the signature, so expiry is not checked.
set -euo pipefail

dir=${1:?usage: otherchain-nodes.sh <directory>}
mkdir -p "$dir"
dir=$(cd "$dir" && pwd)
export GNUPGHOME="$dir/gnupg"
mkdir -p -m 700 "$GNUPGHOME"

if command -v sha256sum >/dev/null; then sha256() { sha256sum "$@"; }; else sha256() { shasum -a 256 "$@"; }; fi

# keys <repository> <ref> <path>: imports every key file under <path> of the
# GitHub repository at <ref>, fetching only that path.
keys() {
	local src="$dir/keys-${1//\//-}"
	git init -q "$src"
	git -C "$src" config core.sparseCheckout true
	printf '/%s/\n' "$3" >"$src/.git/info/sparse-checkout"
	git -C "$src" fetch -q --depth 1 --filter=blob:none "https://github.com/$1" "$2"
	git -C "$src" checkout -q FETCH_HEAD
	for k in "$src/$3"/*; do gpg --batch -q --import "$k" 2>/dev/null || true; done
}

# release <variable> <base url> <tarball> <daemon path in it> <detached|clear> <fingerprint>...
release() {
	local var=$1 base=$2 tarball=$3 daemon=$4 form=$5
	shift 5
	local work="$dir/$var"
	mkdir -p "$work"
	curl -fsSL --retry 3 -o "$work/$tarball" "$base/$tarball"
	local status
	if [ "$form" = detached ]; then
		curl -fsSL --retry 3 -o "$work/SHA256SUMS" "$base/SHA256SUMS"
		curl -fsSL --retry 3 -o "$work/SHA256SUMS.asc" "$base/SHA256SUMS.asc"
		status=$(gpg --batch --status-fd 1 --verify "$work/SHA256SUMS.asc" "$work/SHA256SUMS" 2>/dev/null || true)
	else
		# Only the signed text of a clear-signed file is used.
		curl -fsSL --retry 3 -o "$work/SHA256SUMS.asc" "$base/SHA256SUMS.asc"
		status=$(gpg --batch --status-fd 1 --output "$work/SHA256SUMS" --decrypt "$work/SHA256SUMS.asc" 2>/dev/null || true)
	fi
	if grep -q '^\[GNUPG:\] BADSIG' <<<"$status"; then
		echo "$var: a bad signature on SHA256SUMS" >&2
		exit 1
	fi
	local signed
	signed=$(awk '$2 == "VALIDSIG" { print $NF }' <<<"$status" | sort -u)
	for fpr in "$@"; do
		if ! grep -qx "$fpr" <<<"$signed"; then
			echo "$var: no valid signature on SHA256SUMS by pinned key $fpr" >&2
			exit 1
		fi
	done
	local line
	line=$(grep -E "^[0-9a-f]{64}  $tarball\$" "$work/SHA256SUMS")
	(cd "$work" && sha256 -c - <<<"$line" >&2)
	tar -xzf "$work/$tarball" -C "$work"
	test -x "$work/$daemon"
	echo "$var=$work/$daemon"
}

# The builder keys of Bitcoin Core, at a commit of its signatures repository.
keys bitcoin-core/guix.sigs 15aa366609653998c5254acc697cf04c373ed8c5 builder-keys
keys litecoin-project/litecoin v0.21.5.8 contrib/gitian-keys
keys dogecoin/dogecoin v1.14.9 contrib/gitian-keys

# The primary keys of the eight builders whose signatures on Bitcoin Core
# 32.1's SHA256SUMS were checked on 2026-12-03.
release BITCOIND https://bitcoincore.org/bin/bitcoin-core-32.1 \
	bitcoin-32.1-x86_64-linux-gnu.tar.gz bitcoin-32.1/bin/bitcoind detached \
	0AD83877C1F0CD1EE9BD660AD7CC770B81FD22A8 \
	152812300785C96444D3334D17565732E08E5E41 \
	67AA5B46E7AF78053167FE343B8F814A784218F8 \
	A8FC55F3B04BA3146F3492E79303B33A305224CB \
	E61773CD6E01040E2F1BD78CE7E2984B6289C93A \
	E777299FC265DD04793070EB944D35F9AC3DB76A \
	ED9BDF7AD6A55E232E84524257FF9BDBCC301009 \
	F4FC70F07310028424EFC20A8E4256593F177720

# Litecoin Core and Dogecoin Core each publish one clear-signed SHA256SUMS.asc
# with their release, signed by a key in the project's contrib/gitian-keys.
release LITECOIND https://github.com/litecoin-project/litecoin/releases/download/v0.21.5.8 \
	litecoin-0.21.5.8-x86_64-linux-gnu.tar.gz litecoin-0.21.5.8/bin/litecoind clear \
	D35621D53A1CC6A3456758D03620E9D387E55666

release DOGECOIND https://github.com/dogecoin/dogecoin/releases/download/v1.14.9 \
	dogecoin-1.14.9-x86_64-linux-gnu.tar.gz dogecoin-1.14.9/bin/dogecoind clear \
	DC6EF4A8BF9F1B1E4DE1EE522D3A345B98D0DC1F
