#!/usr/bin/bash
# Builds the install stage for deploy/install.sh: wheels for ciem-engine and
# everything it depends on, the deploy files of the same source, a manifest and
# checksums. Run it as yourself, not root: it needs your read access to the
# private identity-fixtures repository. It writes only under --out.
#
#   deploy/build-wheelhouse.sh --out DIR [--rev REV]   a committed revision (default HEAD)
#   deploy/build-wheelhouse.sh --out DIR --worktree    the working tree. The manifest says
#                                                      source=worktree (uncommitted) and
#                                                      names no source commit.
#
# DIR must be new or empty and outside the repository: it holds the private
# dataset's wheel.
set -euo pipefail
umask 077
export PATH=/usr/sbin:/usr/bin
# pip reuses a cached wheel for a pinned git URL without cloning it. Without the
# cache, identity-fixtures is fetched from its URL on every build.
export PIP_NO_CACHE_DIR=1

die() { printf 'build-wheelhouse: %s\n' "$*" >&2; exit 1; }
mask() { sed -u -e "s#${HOME:-/nonexistent-home}#<home>#g"; }

# export_source REPO DEST REV WORKTREE: fills DEST and prints the manifest's source line.
export_source() {
    local repo=$1 dest=$2 rev=$3 worktree=$4 commit
    if [ "$worktree" = 1 ]; then
        # Tracked and untracked files, minus ignored ones and files deleted in the tree.
        git -C "$repo" ls-files -z --cached --others --exclude-standard |
            while IFS= read -r -d '' file; do
                if [ -e "$repo/$file" ]; then printf '%s\0' "$file"; fi
            done |
            tar -C "$repo" --null --files-from=- -cf - | tar -C "$dest" -xf -
        # Not tied to a commit, even when it happens to match one.
        echo "source=worktree (uncommitted)"
    else
        commit=$(git -C "$repo" rev-parse --verify "${rev}^{commit}") || die "unknown revision"
        git -C "$repo" archive "$commit" | tar -C "$dest" -xf -
        echo "source=commit $commit"
    fi
}

# tree_sums DIR SUBDIR: sha256 and relative path of every file under DIR/SUBDIR.
tree_sums() { (cd "$1" && find "$2" -type f -print0 | LC_ALL=C sort -z | xargs -0 sha256sum); }

# write_manifest SOURCE_LINE SOURCE_DIR FIXTURES_COMMIT PYTHON_VERSION FREEZE_FILE
write_manifest() {
    local source_line=$1 src=$2 fixtures_commit=$3 python_version=$4 freeze=$5
    echo "$source_line"
    echo "source tree sha256: $(tree_sums "$src" . | sha256sum | cut -d' ' -f1)"
    echo "identity-fixtures commit: $fixtures_commit"
    echo "python: $python_version"
    echo "built (UTC): $(date -u +%Y-%m-%dT%H:%M:%SZ)"
    echo "pip freeze (dependencies are not pinned beyond identity-fixtures):"
    sed -e 's/^ciem-engine @ .*/ciem-engine (this source)/' -e 's/^/  /' "$freeze"
    echo "sha256 of the deploy/ files in this source:"
    tree_sums "$src" deploy | sed 's/^/  /'
    echo "sha256 of the tests/ files in this source (not installed):"
    tree_sums "$src" tests | sed 's/^/  /'
}

main() {
    local out="" rev="" worktree=0 repo tmp source_line python vpy fixtures_commit
    while [ $# -gt 0 ]; do
        case "$1" in
            --out) [ $# -ge 2 ] || die "--out needs a directory"; out=$2; shift 2 ;;
            --rev) [ $# -ge 2 ] || die "--rev needs a revision"; rev=$2; shift 2 ;;
            --worktree) worktree=1; shift ;;
            *) die "unknown argument (usage: --out DIR [--rev REV | --worktree])" ;;
        esac
    done
    if [ "$worktree" = 1 ] && [ -n "$rev" ]; then die "--rev and --worktree exclude each other"; fi

    [ "$(id -u)" -ne 0 ] || die "run as your own user, not root"
    [ -n "$out" ] || die "--out DIR is required"
    repo=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd -P)
    out=$(realpath -m -- "$out")
    case "$out/" in "$repo"/*) die "--out must be outside the repository" ;; esac
    if [ -e "$out" ]; then
        [ -d "$out" ] && [ -z "$(ls -A -- "$out")" ] || die "--out exists and is not an empty directory"
    fi

    tmp=$(mktemp -d)
    # shellcheck disable=SC2064
    trap "rm -rf -- '$tmp'" EXIT
    mkdir -p "$out/wheels" "$out/deploy" "$tmp/src"

    source_line=$(export_source "$repo" "$tmp/src" "${rev:-HEAD}" "$worktree")
    [ -f "$tmp/src/deploy/install.sh" ] || die "this source has no deploy/ directory"
    # pip writes build output into its source, so it gets a copy.
    cp -a -- "$tmp/src" "$tmp/build"

    python=/usr/bin/python3
    "$python" -I -B -c 'import sys; sys.exit(sys.version_info < (3, 11))' || die "Python 3.11 or newer is required"
    "$python" -I -B -m venv "$tmp/venv"
    vpy="$tmp/venv/bin/python"

    echo "installing into a temporary environment to resolve versions"
    "$vpy" -I -B -m pip install --quiet --disable-pip-version-check "$tmp/build" 2>&1 | mask
    "$vpy" -I -B -m pip check 2>&1 | mask

    fixtures_commit=$("$vpy" -I -B -c '
import importlib.metadata as m, json
info = json.loads(m.distribution("identity-fixtures").read_text("direct_url.json"))
print(info["vcs_info"]["commit_id"])')
    grep -qF "identity-fixtures.git@${fixtures_commit}\"" "$tmp/src/pyproject.toml" ||
        die "the installed identity-fixtures commit is not the one pyproject.toml pins"

    "$vpy" -I -B -m pip freeze --disable-pip-version-check >"$tmp/freeze.txt"
    grep -v '^ciem-engine ' "$tmp/freeze.txt" >"$tmp/requirements.txt"

    echo "building wheels for exactly those versions"
    "$vpy" -I -B -m pip wheel --quiet --disable-pip-version-check --no-deps \
        --wheel-dir "$out/wheels" -r "$tmp/requirements.txt" "$tmp/build" 2>&1 | mask

    cp -R -- "$tmp/src/deploy/." "$out/deploy/"
    write_manifest "$source_line" "$tmp/src" "$fixtures_commit" \
        "$("$vpy" -I -B -c 'import platform; print(platform.python_version())')" "$tmp/freeze.txt" >"$out/manifest.txt"

    (cd "$out" && find wheels deploy manifest.txt -type f -print0 | LC_ALL=C sort -z | xargs -0 sha256sum >SHA256SUMS)

    mask <"$out/manifest.txt"
    printf 'stage ready: %s (%s wheels)\n' "$out" "$(find "$out/wheels" -name '*.whl' | wc -l)" | mask
    printf 'install with the scripts in the stage: sudo %s/deploy/install.sh --stage %s\n' "$out" "$out" | mask
}

# Sourced by the tests; runs only when executed.
if [ "${BASH_SOURCE[0]}" = "$0" ]; then main "$@"; fi
