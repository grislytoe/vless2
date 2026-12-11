#!/usr/bin/env bash
# Bash parses the complete function before executing a streamed launcher.
# shellcheck source-path=SCRIPTDIR
main() {
    set -Eeuo pipefail
    export PATH=/usr/sbin:/usr/bin:/sbin:/bin
    unset PYTHONPATH PYTHONHOME
    umask 077
    die() { printf 'ERROR: %s\n' "$*" >&2; exit 1; }

    local DOMAIN="" INBOUND="" OUTBOUND="" IP_MODE=auto archive="" update=false check_only=false mode
    while (( $# )); do
        case "$1" in
            --domain)
                [[ $# -ge 2 && -n "$2" && "$2" != --* ]] || die 'Give a domain after --domain.'
                DOMAIN=$2
                shift
                ;;
            --domain=*) DOMAIN=${1#*=}; [[ -n "$DOMAIN" ]] || die 'Give a domain after --domain=.' ;;
            --inbound=*) INBOUND=${1#*=}; [[ -n "$INBOUND" ]] || die 'Give an IPv4 after --inbound=.' ;;
            --outbound=*) OUTBOUND=${1#*=}; [[ -n "$OUTBOUND" ]] || die 'Give an IPv4 after --outbound=.' ;;
            --archive=*) archive=${1#*=}; [[ -n "$archive" ]] || die 'Give a path after --archive=.' ;;
            --check) check_only=true ;;
            --update) update=true ;;
            --single-ip|--dual-ip)
                mode=${1#--}
                [[ "$IP_MODE" == auto || "$IP_MODE" == "$mode" ]] || die 'Choose either --single-ip or --dual-ip.'
                IP_MODE=$mode
                ;;
            --help|-h)
                cat <<'HELP'
Usage: sudo bash start.sh [--single-ip|--dual-ip] [--domain vpn.example.com] [--inbound=IP] [--outbound=IP]
                          [--check] [--archive=/path/Xray-linux-64.zip]
       sudo bash start.sh --update [--single-ip] [--archive=/path/Xray-linux-64.zip]
HELP
                return
                ;;
            *) die "Unknown option: $1. See --help." ;;
        esac
        shift
    done
    if [[ "$update" == true ]]; then
        [[ "$IP_MODE" != dual-ip ]] || die 'Use --dual-ip for installation. --update uses saved addresses.'
        [[ -z "$DOMAIN$INBOUND$OUTBOUND" && "$check_only" == false ]] \
            || die 'Use --update with saved parameters. Omit --check and domain/IP overrides.'
        [[ -f /var/lib/vless-optimized/settings.json ]] || die 'No managed VPN found; update refused.'
    fi

    [[ $EUID -eq 0 ]] || die 'Run through sudo bash or from a root SSH session.'
    [[ -d /run/systemd/system ]] || die 'A full Ubuntu/Debian VPS with systemd is required.'
    # shellcheck source=/dev/null
    source /etc/os-release
    case "$ID:$VERSION_ID" in
        ubuntu:22.04|ubuntu:24.04|debian:12|debian:13) ;;
        *) die "Unsupported operating system: $ID $VERSION_ID" ;;
    esac
    case "$(uname -m)" in x86_64|aarch64|arm64) ;; *) die 'x86_64 or ARM64 is required.' ;; esac
    export DEBIAN_FRONTEND=noninteractive
    if ! command -v curl >/dev/null || ! command -v python3 >/dev/null || \
       ! command -v ip >/dev/null || ! command -v flock >/dev/null || \
       ! command -v tar >/dev/null || ! command -v sha256sum >/dev/null || \
       [[ ! -f /etc/ssl/certs/ca-certificates.crt ]]; then
        apt-get update
        apt-get install -y ca-certificates curl python3 iproute2 util-linux tar coreutils
    fi

    # Immutable package revision. The launcher's pin is outside the package it verifies.
    REVISION=2ebf92b96bfaa2303e1eb66e023aceee731c58a8
    ARCHIVE_SHA256=65d99d07db91c7347b6ff286d9b146d14b26f51eae00de7d98704fdc55f050f5
    WORK=$(mktemp -d /tmp/vless-release.XXXXXXXX)
    trap '[[ "$WORK" == /tmp/vless-release.* ]] && rm -rf -- "$WORK"' EXIT
    curl --proto '=https' --tlsv1.2 -fsSL --retry 3 --connect-timeout 15 --max-time 180 \
        "https://codeload.github.com/grislytoe/vless2/tar.gz/$REVISION" -o "$WORK/kit.tar.gz"
    printf '%s  %s\n' "$ARCHIVE_SHA256" "$WORK/kit.tar.gz" | sha256sum -c -
    tar -xzf "$WORK/kit.tar.gz" --strip-components=1 -C "$WORK"
    (cd "$WORK" && sha256sum --strict -c SHA256SUMS)

    local -a args=()
    if [[ -n "$archive" ]]; then args+=("--archive=$archive"); fi
    if [[ "$IP_MODE" != auto ]]; then args+=("--$IP_MODE"); fi
    if [[ "$update" == true ]]; then
        bash "$WORK/install.sh" --update "${args[@]}"
        return
    fi
    # shellcheck source=inputs.sh
    source "$WORK/inputs.sh"
    collect_inputs
    args+=("--domain=$DOMAIN" "--inbound=$INBOUND" "--outbound=$OUTBOUND")
    bash "$WORK/install.sh" --check "${args[@]}"
    if [[ "$check_only" == false ]]; then
        bash "$WORK/install.sh" --install "${args[@]}"
    fi
}
main "$@"
