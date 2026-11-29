#!/usr/bin/bash
# Guarded installer for the scheduled ciem-engine run (synthetic fixtures only).
# DRY RUN unless GO=1: it prints what it would do and changes nothing.
#
#   sudo DIR/deploy/install.sh --stage DIR           dry run
#   sudo GO=1 DIR/deploy/install.sh --stage DIR      install or reinstall (timers stay as they are)
#   sudo GO=1 DIR/deploy/install.sh --enable-timers  enable and start both timers
#
# DIR comes from deploy/build-wheelhouse.sh; everything installed comes from it.
# Run the stage's own copy of this script, so that what runs is what the stage's
# manifest hashes.
# No network access. Output masks home paths, the calling user, URLs and
# IPv4 addresses. The environment file is never printed.
set -euo pipefail
export PATH=/usr/sbin:/usr/bin LC_ALL=C
umask 022

readonly SERVICE_USER=ciem-engine
readonly PREFIX=/opt/ciem-engine
readonly ETC_DIR=/etc/ciem-engine
readonly ENV_FILE=/etc/ciem-engine/ciem-engine.env
readonly LOG_DIR=/var/log/ciem-engine
readonly UNIT_DIR=/etc/systemd/system
readonly LOGROTATE_FILE=/etc/logrotate.d/ciem-engine
readonly UNITS=(ciem-engine@.service ciem-engine@.timer ciem-engine-failure@.service)
readonly TIMERS=(ciem-engine@aws.timer ciem-engine@gcp.timer)
GO=${GO:-0}

die() { printf 'STOP: %s\n' "$*" >&2; exit 1; }
say() { printf '%s\n' "$*"; }
run() {
    if [ "$GO" = 1 ]; then
        say "+ $*"
        "$@"
    else
        say "would run: $*"
    fi
}

mask() {
    local caller home dir
    local -a rules=()
    caller=${SUDO_USER:-$(id -un)}
    home=$(getent passwd "$caller" | cut -d: -f6 || true)
    for dir in "${HOME:-}" "$home"; do
        case "$dir" in "" | / | /root) ;; *) rules+=(-e "s#${dir}#<home>#g") ;; esac
    done
    rules+=(-e 's#[a-z][a-z0-9+.-]*://[^[:space:]]+#<url>#g' -e 's#([0-9]{1,3}\.){3}[0-9]{1,3}#<ip>#g')
    if [ "$caller" != root ]; then rules+=(-e "s#\\b${caller}\\b#<user>#g"); fi
    sed -u -E "${rules[@]}"
}

check_paths() {
    local path
    for path in "$PREFIX" "$ETC_DIR" "$ENV_FILE" "$LOG_DIR" "$UNIT_DIR" "$LOGROTATE_FILE"; do
        [ "$(realpath -m -- "$path")" = "$path" ] || die "$path is, or is under, a symlink"
    done
}

check_stage() {
    local stage=$1 file listed present
    [ -d "$stage" ] || die "no such stage directory (build it with deploy/build-wheelhouse.sh)"
    [ -f "$stage/SHA256SUMS" ] && [ -f "$stage/manifest.txt" ] || die "not a stage: SHA256SUMS or manifest.txt is missing"
    [ -z "$(find "$stage" -type l)" ] || die "the stage contains a symlink"
    (cd "$stage" && sha256sum --check --quiet --strict SHA256SUMS >/dev/null 2>&1) || die "stage checksums do not match"
    listed=$(sed 's/^[0-9a-f]\{64\} [ *]//' "$stage/SHA256SUMS" | sort)
    present=$(cd "$stage" && find . -type f ! -path ./SHA256SUMS | sed 's#^\./##' | sort)
    [ "$listed" = "$present" ] || die "the stage's files differ from the list in SHA256SUMS"
    for file in deploy/bin/ciem-run-check.py deploy/ciem-engine.env.example deploy/ciem-engine.logrotate "${UNITS[@]/#/deploy/systemd/}"; do
        [ -f "$stage/$file" ] || die "the stage is missing $file"
    done
    compgen -G "$stage/wheels/ciem_engine-*.whl" >/dev/null || die "the stage has no ciem-engine wheel"
    compgen -G "$stage/wheels/identity_fixtures-*.whl" >/dev/null || die "the stage has no identity-fixtures wheel"
}

do_install() {
    local stage=$1 unit shell active
    check_paths
    check_stage "$stage"
    /usr/bin/python3 -I -B -c 'import sys; sys.exit(sys.version_info < (3, 11))' || die "/usr/bin/python3 must be 3.11 or newer"
    active=$(systemctl list-units --type=service --state=active,activating --no-legend --plain 'ciem-engine*' 2>/dev/null || true)
    [ -z "$active" ] || die "a ciem-engine service is running; wait for it to finish"
    if [ -e "$ENV_FILE" ]; then
        [ "$(stat -c '%U:%G %a' "$ENV_FILE")" = "root:root 600" ] || die "$ENV_FILE exists but is not root:root 600"
    fi
    say "stage checksums match. Its manifest:"
    sed 's/^/  /' "$stage/manifest.txt"

    if getent passwd "$SERVICE_USER" >/dev/null; then
        shell=$(getent passwd "$SERVICE_USER" | cut -d: -f7)
        case "$shell" in */nologin) ;; *) die "user $SERVICE_USER exists with a login shell" ;; esac
        say "user $SERVICE_USER exists, left as it is"
    else
        run useradd --system --user-group --no-create-home --home-dir /nonexistent --shell /usr/sbin/nologin "$SERVICE_USER"
    fi

    run install -d -o root -g "$SERVICE_USER" -m 0750 "$PREFIX" "$PREFIX/bin"
    if [ -e "$PREFIX/venv" ]; then run rm -rf -- /opt/ciem-engine/venv; fi
    run /usr/bin/python3 -I -B -m venv "$PREFIX/venv"
    run "$PREFIX/venv/bin/python" -I -B -m pip install --quiet --disable-pip-version-check \
        --no-cache-dir --no-index --no-deps "$stage"/wheels/*.whl
    run "$PREFIX/venv/bin/python" -I -B -m pip check --disable-pip-version-check
    run install -o root -g "$SERVICE_USER" -m 0640 "$stage/deploy/bin/ciem-run-check.py" "$PREFIX/bin/ciem-run-check.py"
    run install -o root -g "$SERVICE_USER" -m 0640 "$stage/manifest.txt" "$PREFIX/manifest.txt"
    run chgrp -R "$SERVICE_USER" "$PREFIX"
    run chmod -R u=rwX,g=rX,o= "$PREFIX"

    for unit in "${UNITS[@]}"; do
        run install -o root -g root -m 0644 "$stage/deploy/systemd/$unit" "$UNIT_DIR/$unit"
    done
    run install -o root -g root -m 0644 "$stage/deploy/ciem-engine.logrotate" "$LOGROTATE_FILE"

    # Created in place, so it takes the label of /etc; a moved file would keep its own.
    run install -d -o root -g root -m 0755 "$ETC_DIR"
    if [ -e "$ENV_FILE" ]; then
        say "keeping the existing $ENV_FILE (not read, not changed)"
    else
        run install -o root -g root -m 0600 "$stage/deploy/ciem-engine.env.example" "$ENV_FILE"
    fi

    run restorecon -RF "$PREFIX" "$ETC_DIR"
    run restorecon -F "${UNITS[@]/#/$UNIT_DIR/}" "$LOGROTATE_FILE"
    if [ -d "$LOG_DIR" ]; then run restorecon -RF "$LOG_DIR"; fi
    run systemctl daemon-reload
    run ls -ldZ "$PREFIX" "$PREFIX/venv/bin/ciem-engine" "$PREFIX/bin/ciem-run-check.py" "$ETC_DIR" "$ENV_FILE" \
        "$LOGROTATE_FILE" "${UNITS[@]/#/$UNIT_DIR/}"

    say ""
    say "Next:"
    say "  1. sudoedit $ENV_FILE   and set CIEM_PUSHGATEWAY_URL"
    say "  2. sudo GO=1 $0 --enable-timers"
}

do_enable() {
    local unit
    check_paths
    for unit in "${UNITS[@]}"; do
        [ -f "$UNIT_DIR/$unit" ] || die "$unit is not installed"
    done
    if [ "$(id -u)" -eq 0 ]; then
        grep -Eq '^CIEM_PUSHGATEWAY_URL=.+' "$ENV_FILE" || die "CIEM_PUSHGATEWAY_URL is empty or missing in $ENV_FILE"
    else
        say "not root: cannot check that $ENV_FILE sets a URL"
    fi
    run systemctl enable --now "${TIMERS[@]}"
    run systemctl list-timers --no-pager 'ciem-engine@*'
}

usage() { die "usage: install.sh --stage DIR | --enable-timers   (GO=1 to act)"; }

main() {
    local action stage=""
    case "${1:-}" in
        --stage)
            [ $# -eq 2 ] || usage
            action=install
            stage=$(realpath -m -- "$2")
            ;;
        --enable-timers)
            [ $# -eq 1 ] || usage
            action=enable
            ;;
        *) usage ;;
    esac
    case "$GO" in 0 | 1) ;; *) die "GO must be 0 or 1" ;; esac
    if [ "$GO" = 1 ]; then
        [ "$(id -u)" -eq 0 ] || die "GO=1 needs root"
        say "mode: APPLY"
    else
        say "mode: DRY RUN (nothing is changed; GO=1 to act)"
    fi
    if [ "$action" = install ]; then do_install "$stage"; else do_enable; fi
    if [ "$GO" = 0 ]; then say "DRY RUN complete: nothing was changed."; fi
}

set +e
(
    set -e
    main "$@"
) 2>&1 | mask
exit "${PIPESTATUS[0]}"
