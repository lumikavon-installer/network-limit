#!/usr/bin/env bash
set -euo pipefail

if [[ $# -ne 1 || -z $1 ]]; then
    printf 'Usage: %s OUTPUT_DIR\n' "$0" >&2
    exit 2
fi

mkdir -p -- "$1"
output_dir=$(cd -- "$1" && pwd -P)
cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.."

spec=packaging/network-limit.spec
dist=(--define 'dist .oe2403')
source_root=$(rpmspec "${dist[@]}" -q --srpm --qf '%{NAME}-%{VERSION}\n' "$spec")
rpm_path=$(rpmspec "${dist[@]}" -q --rpms --qf '%{ARCH}/%{NAME}-%{VERSION}-%{RELEASE}.%{ARCH}.rpm\n' "$spec")
source_archive=$source_root.tar.gz

build_dir=$(mktemp -d)
trap 'rm -rf -- "$build_dir"' EXIT
rpm_dir=$build_dir/rpm
mkdir -p -- "$build_dir/$source_root" "$rpm_dir"/{BUILD,BUILDROOT,RPMS,SOURCES,SPECS,SRPMS}

# Include the build inputs explicitly so local state cannot enter the source archive.
cp --parents -- Cargo.toml Cargo.lock README.md \
    src/{firewall,main,probe,store,web}.rs \
    web/{app.css,app.js,index.html} \
    packaging/{build-rpm.sh,firewalld-network-limit.conf,network-limit-ipsets.service,network-limit.service,network-limit.spec,network-limit.sysusers} \
    "$build_dir/$source_root"
tar -C "$build_dir" -czf "$rpm_dir/SOURCES/$source_archive" -- "$source_root"

(cd -- "$build_dir/$source_root" && cargo fetch --locked)
CARGO_TARGET_DIR="$build_dir/target" rpmbuild -bb "${dist[@]}" --define "_topdir $rpm_dir" "$spec"

rpm_file=${rpm_path##*/}
cp -- "$rpm_dir/RPMS/$rpm_path" "$rpm_dir/SOURCES/$source_archive" "$build_dir"
(cd -- "$build_dir" && sha256sum -- "$rpm_file" "$source_archive" > SHA256SUMS)
cp -- "$build_dir/$rpm_file" "$build_dir/$source_archive" "$build_dir/SHA256SUMS" "$output_dir"
