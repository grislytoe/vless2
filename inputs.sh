#!/usr/bin/env bash
# Shared interactive input. Values always come from the current SSH operator.
INPUTS_BASE=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
prompt_value() {
    local kind=$1 prompt=$3
    local -n field=$2
    while true; do
        read -e -r -p "$prompt" field </dev/tty || die 'Input cancelled.'
        if [[ "$kind" == outbound && -z "$field" ]]; then field=$INBOUND; fi
        if python3 - "$INPUTS_BASE" "$kind" "$field" <<'PY'
import ipaddress, sys
sys.path.insert(0, sys.argv[1])
from config import DEFAULTS, validate
try:
    if sys.argv[2] == 'domain':
        validate(dict(DEFAULTS, domain=sys.argv[3]))
    else:
        ipaddress.IPv4Address(sys.argv[3])
except ValueError as exc:
    print(f'Invalid value: {exc} Please enter this field again.', file=sys.stderr)
    raise SystemExit(1)
PY
        then break; fi
    done
}
collect_inputs() {
    local mode=${IP_MODE:-auto}
    if [[ -z "$DOMAIN" ]]; then
        [[ -r /dev/tty ]] || die 'A TTY is required to enter the domain. Use ssh -t or pass --domain.'
        printf '\nSetup needs a domain with DNS A pointing to an assigned public IPv4.\n'
        printf 'Currently assigned IPv4 addresses:\n'
        ip -o -4 addr show scope global
        prompt_value domain DOMAIN 'Domain (e.g. vpn.example.com): '
        if [[ "$mode" == auto ]]; then
            if [[ -z "$INBOUND" ]]; then prompt_value inbound INBOUND 'Incoming public IPv4 (TCP 443, domain DNS A): '; fi
            if [[ -z "$OUTBOUND" ]]; then prompt_value outbound OUTBOUND 'Outgoing public IPv4 (Enter to reuse incoming): '; fi
        fi
    elif [[ -z "$INBOUND" || -z "$OUTBOUND" ]]; then
        printf 'Currently assigned IPv4 addresses:\n'
        ip -o -4 addr show scope global
    fi

    if [[ -z "$INBOUND" || -z "$OUTBOUND" ]]; then
        local detected
        local -a addresses
        detected=$(python3 "$INPUTS_BASE/preflight.py" --detect-addresses \
            --domain "$DOMAIN" --inbound "$INBOUND" --outbound "$OUTBOUND" --ip-mode "$mode") \
            || die 'Address selection failed. See the error above.'
        mapfile -t addresses <<< "$detected"
        [[ ${#addresses[@]} -eq 2 ]] || die 'Expected incoming and outgoing IPv4 values.'
        INBOUND=${addresses[0]}
        OUTBOUND=${addresses[1]}
        printf 'Incoming IPv4: %s. Outgoing IPv4: %s.\n' "$INBOUND" "$OUTBOUND"
    fi
    [[ -n "$DOMAIN" && -n "$INBOUND" && -n "$OUTBOUND" ]] || die 'Domain and incoming/outgoing IPv4 values are required.'
}
