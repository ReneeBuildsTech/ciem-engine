#!/usr/bin/bash
# Guarded uninstaller for the scheduled ciem-engine run. DRY RUN unless GO=1.
#
#   sudo DIR/deploy/uninstall.sh                   dry run
#   sudo GO=1 DIR/deploy/uninstall.sh              remove the timers, units, rotation file and /opt/ciem-engine;
#                                                  keeps the user, the logs and the environment file
#   sudo GO=1 DIR/deploy/uninstall.sh --purge      also delete the logs, the environment file and the user
#
# DIR is the stage the install came from. It needs nothing else from the stage.
#
# Add --purge without GO=1 to see what a purge would delete. Purging destroys
# the audit logs; nothing can bring them back.
set -euo pipefail
export PATH=/usr/sbin:/usr/bin LC_ALL=C

readonly SERVICE_USER=ciem-engine
readonly PREFIX=/opt/ciem-engine
readonly ETC_DIR=/etc/ciem-engine
readonly ENV_FILE=/etc/ciem-engine/ciem-engine.env
readonly LOG_DIR=/var/log/ciem-engine
readonly UNIT_DIR=/etc/systemd/system
readonly LOGROTATE_FILE=/etc/logrotate.d/ciem-engine
readonly STAMP_DIR=/var/lib/systemd/timers
readonly UNITS=(ciem-engine@.service ciem-engine@.timer ciem-engine-failure@.service)
readonly TIMERS=(ciem-engine@aws.timer ciem-engine@gcp.timer)
readonly SERVICES=(ciem-engine@aws.service ciem-engine@gcp.service
    ciem-engine-failure@aws.service ciem-engine-failure@gcp.service)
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
# For steps that have nothing to do on a partial install.
try() { run "$@" || say "  (that step reported an error; continuing)"; }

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

uninstall() {
    local purge=$1 path
    for path in "$PREFIX" "$ETC_DIR" "$ENV_FILE" "$LOG_DIR" "$LOGROTATE_FILE"; do
        [ "$(realpath -m -- "$path")" = "$path" ] || die "$path is, or is under, a symlink"
    done

    if [ -f "$UNIT_DIR/ciem-engine@.timer" ]; then
        try systemctl disable --now "${TIMERS[@]}"
        try systemctl stop "${SERVICES[@]}"
        # Removes the Persistent= stamp files; it has to run while the unit exists.
        try systemctl clean --what=state "${TIMERS[@]}"
    else
        say "the timer unit is not installed; skipping systemctl disable, stop and clean"
    fi
    try systemctl reset-failed "${SERVICES[@]}"
    run rm -f -- "${UNITS[@]/#/$UNIT_DIR/}" "$LOGROTATE_FILE"
    if [ -e "$PREFIX" ]; then run rm -rf -- /opt/ciem-engine; fi
    run systemctl daemon-reload
    if [ "$GO" = 1 ]; then
        say "timer stamp files left (expected none): $(find "$STAMP_DIR" -maxdepth 1 -name 'stamp-ciem-engine@*' 2>/dev/null | wc -l)"
    fi

    if [ "$purge" = 0 ]; then
        say ""
        say "kept: user $SERVICE_USER, $LOG_DIR (audit logs and failure records), $ENV_FILE"
        say "  (--purge deletes them)"
        return 0
    fi

    say ""
    say "PURGE: permanently deletes $LOG_DIR, $ETC_DIR and the user $SERVICE_USER"
    if [ "$(id -u)" -eq 0 ]; then
        for path in "$LOG_DIR" "$ETC_DIR"; do
            if [ -d "$path" ]; then ls -lZ -- "$path"; else say "$path does not exist"; fi
        done
    else
        say "not root: cannot list what is in them"
    fi
    run rm -rf -- /var/log/ciem-engine /etc/ciem-engine
    if getent passwd "$SERVICE_USER" >/dev/null; then run userdel "$SERVICE_USER"; fi
    if [ "$GO" = 1 ] && getent group "$SERVICE_USER" >/dev/null; then run groupdel "$SERVICE_USER"; fi
}

main() {
    local purge=0
    case "$#:${1:-}" in
        0:) ;;
        1:--purge) purge=1 ;;
        *) die "usage: uninstall.sh [--purge]   (GO=1 to act)" ;;
    esac
    case "$GO" in 0 | 1) ;; *) die "GO must be 0 or 1" ;; esac
    if [ "$GO" = 1 ]; then
        [ "$(id -u)" -eq 0 ] || die "GO=1 needs root"
        say "mode: APPLY"
    else
        say "mode: DRY RUN (nothing is changed; GO=1 to act)"
    fi
    uninstall "$purge"
    if [ "$GO" = 0 ]; then say "DRY RUN complete: nothing was changed."; fi
}

set +e
(
    set -e
    main "$@"
) 2>&1 | mask
exit "${PIPESTATUS[0]}"
