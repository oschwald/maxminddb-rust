#!/usr/bin/env bash

# Test the library as a fresh downstream dependency. In particular, the
# repository's lockfile and dev-dependencies must not mask consumer failures.
set -euo pipefail

repo=$(cd -- "$(dirname -- "$0")/.." && pwd)
# With a release manifest, test the exact crate on crates.io instead of a path.
manifest="$repo/Cargo.toml"
registry=false
if [[ $# -eq 2 && $1 == --published ]]; then
    manifest=$2
    registry=true
elif [[ $# -ne 0 ]]; then
    echo "Usage: $0 [--published RELEASE_CARGO_TOML]" >&2
    exit 2
fi

if ! python3 -c 'import tomllib' >/dev/null 2>&1; then
    echo "Python 3.11+ is required; install and activate the tools from mise.toml." >&2
    exit 1
fi

scratch=$(mktemp -d)
trap 'rm -rf -- "$scratch"' EXIT

toolchain=$(python3 - "$repo" "$scratch" "$manifest" "$registry" <<'PY'
import json
import pathlib
import sys
import tomllib

repo = pathlib.Path(sys.argv[1])
scratch = pathlib.Path(sys.argv[2])
with pathlib.Path(sys.argv[3]).open("rb") as manifest:
    package = tomllib.load(manifest)
if sys.argv[4] == "true":
    dependency = f'version = "={package["package"]["version"]}"'
else:
    dependency = f'path = {json.dumps(str(repo))}'

msrv = package["package"]["rust-version"]
# Check the actual minimum, rather than the final patch of a minor release.
if msrv.count(".") == 1:
    msrv += ".0"

for name, features in (("default", []), ("all", sorted(package.get("features", {})))):
    consumer = scratch / name
    (consumer / "src").mkdir(parents=True)
    (consumer / "src/main.rs").write_text(
        "fn main() { let _ = std::mem::size_of::<maxminddb::MaxMindDbError>(); }\n"
    )
    (consumer / "Cargo.toml").write_text(
        '[package]\nname = "msrv-consumer"\nversion = "0.0.0"\nedition = "2021"\n'
        f'rust-version = {json.dumps(msrv)}\n'
        '[dependencies]\n'
        f'maxminddb = {{ {dependency}, '
        f'features = {json.dumps(features)} }}\n'
    )
print(msrv)
PY
)

# Use the consumer's Cargo version, not a newer Cargo's MSRV-aware resolver.
if ! rustup run "$toolchain" rustc --version; then
    rustup toolchain install "$toolchain" --profile minimal
fi

for features in default all; do
    echo "Checking fresh consumer ($features features) with Rust $toolchain"
    (cd "$scratch/$features" && cargo +"$toolchain" check)
done
