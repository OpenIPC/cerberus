#!/bin/sh
set -eu

DIST="${CERBERUS_DIST:-${STREQ_DIST:-https://github.com/OpenIPC/cerberus/releases/latest/download}}"
CAMEX_DIST="${CERBERUS_CAMEX_DIST:-https://github.com/OpenIPC/camex/releases/latest/download}"
API="${CERBERUS_API:-${STREQ_API:-https://cloud-api.openipc.ru/v1}}"
DOCS="${CERBERUS_DOCS:-${STREQ_DOCS:-https://cloud.openipc.ru/docs/openipc-camera/#codes}}"

AGENT=/usr/sbin/cerberus
CAMEX_BIN=/usr/sbin/camex
INIT=/etc/init.d/S99cerberus
CONF=/etc/cerberus
HOOK=/usr/sbin/motion.sh
KEYS="node_id fabric overlay_ip hub_endpoint hub_pubkey allowed_ips network_subnet hub_ip
      n3n_community n3n_key n3n_supernode n3n_gateway_ip n3n_user n3n_password n3n_cipher n3n_gen
      n3n_bin n3n_iface n3n_conf n3n_federation_pubkey
      camex_endpoint camex_pubkey camex_client_id camex_psk camex_gateway_ip camex_transport
      camex_gen camex_bin camex_tun_dev
      claim_code device_key device_pubkey api enrollment_token hostname kind iface subnet ca heartbeat
      ping_target ping_interval ping_timeout ping_fails events snapshot_url"

say() { echo "cerberus: $*"; }
die() { echo "cerberus: E$1" >&2; echo "cerberus: $DOCS" >&2; exit "$1"; }

stop_agent() {
    if [ -x "$INIT" ]; then
        "$INIT" stop >/dev/null 2>&1 || true
    fi
}

uninstall() {
    command -v fw_setenv >/dev/null 2>&1 || die 11

    stop_agent

    iface=$(fw_printenv -n cerberus_iface 2>/dev/null || fw_printenv -n streq_iface 2>/dev/null || true)
    ip link del dev "${iface:-wg0}" >/dev/null 2>&1 || true

    for name in $KEYS; do
        for prefix in cerberus streq; do
            if fw_printenv -n "${prefix}_$name" >/dev/null 2>&1; then
                fw_setenv "${prefix}_$name" >/dev/null 2>&1 || die 30
            fi
        done
    done

    if grep -q CERBERUS_HOOK=1 "$HOOK" 2>/dev/null; then
        if [ -e "$HOOK.orig" ]; then
            mv -f "$HOOK.orig" "$HOOK" || die 30
        else
            rm -f "$HOOK" || die 30
        fi
    fi

    rm -f "$INIT" || die 30
    rm -f "$AGENT" "$CAMEX_BIN" || die 30
    rm -rf "$CONF" /etc/streq || die 30
    say "removed"
}

MODE=install
TOKEN=""
WANT_CAMEX="${CERBERUS_INSTALL_CAMEX:-0}"
while [ $# -gt 0 ]; do
    case "$1" in
        --uninstall) MODE=uninstall; shift ;;
        --camex) WANT_CAMEX=1; shift ;;
        -*) die 19 ;;
        *) TOKEN="$1"; shift ;;
    esac
done

[ "$(id -u)" = 0 ] || die 10

if [ "$MODE" = uninstall ]; then
    uninstall
    exit 0
fi

command -v fw_printenv >/dev/null 2>&1 || die 11
chip=$(fw_printenv -n soc 2>/dev/null | tr 'A-Z' 'a-z' | tr -d ' \t\r') || chip=""
machine=$(uname -m)

case "$machine" in
    aarch64|arm64) arch=aarch64 ;;
    arm*) arch=arm ;;
    mips*)
        if [ "$(dd if=/bin/sh bs=1 skip=5 count=1 2>/dev/null | od -An -tx1 | tr -d ' ')" = 01 ]; then
            arch=mipsel
        else
            arch=""
        fi
        ;;
    x86_64|amd64) arch=x86_64 ;;
    *) arch="" ;;
esac

say "chip ${chip:-?}, cpu $machine"

if [ -z "$arch" ]; then
    curl -fsL -m 5 -o /dev/null -X POST -H 'Content-Type: application/json' \
        -d "{\"chip\":\"${chip:-$machine}\"}" "$API/builds/missing" 2>/dev/null || true
    die 13
fi

tmp="/tmp/cerberus.$$"
trap 'rm -f "$tmp" "$tmp.sums" "$tmp.camex"' EXIT INT TERM

curl -fsL -o "$tmp" "$DIST/cerberus-$arch" || die 14

if command -v sha256sum >/dev/null 2>&1; then
    curl -fsL -o "$tmp.sums" "$DIST/SHA256SUMS" || die 15
    want=$(awk -v n="cerberus-$arch" '$2 == n || $2 == "*" n { print $1 }' "$tmp.sums")
    have=$(sha256sum "$tmp" | cut -d' ' -f1)
    [ -n "$want" ] && [ "$want" = "$have" ] || die 15
    say "cerberus-$arch sha256 ok"
fi

stop_agent

chmod 0755 "$tmp" || die 16
mv "$tmp" "$AGENT" || die 16
"$AGENT" init-script "$INIT" || die 16
mkdir -p "$CONF" || die 16
chmod 0700 "$CONF" || die 16
say "installed $AGENT"

if [ "$WANT_CAMEX" != 1 ]; then
    wg_chk="wgchk$$"
    if ip link add dev "$wg_chk" type wireguard >/dev/null 2>&1; then
        ip link del dev "$wg_chk" >/dev/null 2>&1 || true
    else
        WANT_CAMEX=1
    fi
fi

if [ "$WANT_CAMEX" = 1 ] && [ ! -x "$CAMEX_BIN" ]; then
    case "$arch" in
        arm|mipsel) camex_file="camex-$arch-client" ;;
        *) camex_file="camex-$arch" ;;
    esac
    if curl -fsL -o "$tmp.camex" "$CAMEX_DIST/$camex_file"; then
        chmod 0755 "$tmp.camex" || die 16
        mv "$tmp.camex" "$CAMEX_BIN" || die 16
        say "installed $CAMEX_BIN ($camex_file)"
    else
        say "warning: could not download $camex_file"
    fi
fi

if [ -z "$TOKEN" ]; then
    say "E20"
    say "$DOCS"
    echo "    fw_setenv cerberus_api '$API'"
    echo "    fw_setenv cerberus_enrollment_token 'tok_...'"
    echo "    $INIT restart"
    exit 0
fi

fw_setenv cerberus_api "$API" || die 17
fw_setenv cerberus_enrollment_token "$TOKEN" || die 17

"$INIT" restart >/dev/null 2>&1 || die 18
say "started"

claim=""
i=0
while [ "$i" -lt 40 ]; do
    st=$(CERBERUS_PING_INTERVAL=0 "$AGENT" status 2>/dev/null || true)
    node=$(echo "$st" | awk '$1 == "node" { print $2 }')
    claim=$(echo "$st" | awk '$1 == "claim" && $2 == "code" { print $3 }')
    if [ -n "$node" ] && [ "$node" != "(not" ] && [ -n "$claim" ] && [ "$claim" != "-" ]; then
        break
    fi
    claim=""
    i=$((i + 1))
    sleep 1
done

if [ -n "$claim" ]; then
    say "claim $claim"
else
    say "E21"
    say "$DOCS"
    echo "    cerberus status"
fi
