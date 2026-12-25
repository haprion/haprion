#!/bin/bash
#
# The installation helpers a node's step needs, and the start every step
# shares: strict mode, the fixed names and defaults, log and die, the error
# trap. Sourced by lib.sh for the manager's steps, and on its own on a node.
#
# The node package carries this file and not lib.sh. Its digest is part of the
# record of which step 4 last ran (node-installation.sh), so a change made for
# the manager alone does not ask every node to run haprion-node-prepare again
# (review 26-10-25, decision point 3). A test holds this file to what the
# node's callers reach, and lib.sh to define nothing they call.

# shellcheck shell=bash

set -Eeuo pipefail

# shellcheck source=accounts.sh
source "$(dirname "${BASH_SOURCE[0]}")/accounts.sh"

#
# What the script is doing right now, in words, for an error that has no words
# of its own (B302: an exit code alone helps nobody).
#
CURRENT_STEP=""

#
# Where the operator ran the step from. Every script that sources this file
# first does  cd "$(dirname "$0")"  (a test holds them to it), and that cd
# leaves the caller's directory in OLDPWD - so an answers file named relative
# to where the operator stood is still found.
#
CALLER_DIR="${OLDPWD:-$PWD}"
caller_path() { if [[ "$1" == /* ]]; then echo "$1"; else echo "${CALLER_DIR}/$1"; fi; }

log()  { echo "[$(date '+%H:%M:%S')] $*"; }
step() { CURRENT_STEP="$*"; echo; echo "== $*"; }
warn() { echo "WARNING: $*" >&2; }
die()  { echo "ERROR: $*" >&2; exit 1; }

#
# An error in three parts, the shape haprion-setup shows: what went wrong, why,
# and what to do about it. Every line is prefixed so the setup command can
# lift them out of a step's log.
#
fail() {
    local what="$1" why="${2:-}" todo="${3:-}" line
    echo "ERROR: ${what}" >&2
    # One prefix a line: a reason taken from a journal may be several.
    while IFS= read -r line; do
        [[ -z "$line" ]] || echo "WHY: ${line}" >&2
    done <<<"$why"
    while IFS= read -r line; do
        [[ -z "$line" ]] || echo "TODO: ${line}" >&2
    done <<<"$todo"
    exit 1
}

#
# A command that failed under `set -e` without a die of its own: named, with
# the step it stopped and its exit code, instead of the script ending in
# silence. Reported once, by the script itself - not again by each command
# substitution the failure passed through.
#
on_command_failed() {
    local status="$1" command="$2"
    [[ "$BASHPID" == "$$" ]] || return 0
    echo "ERROR: the command '${command}' stopped with exit code ${status}${CURRENT_STEP:+ while doing: ${CURRENT_STEP}}" >&2
}
trap 'on_command_failed "$?" "$BASH_COMMAND"' ERR

need_root() {
    [[ $EUID -eq 0 ]] || die "run this with sudo"
}

#
# The project's accounts and groups (B266): one sysusers fragment from
# install/sysusers/, installed where systemd reads it at boot and applied now.
# systemd-sysusers creates what is missing and leaves what exists - an account
# made by an earlier installation keeps its UID and everything it owns.
#
apply_sysusers() {
    local fragment="$1" target
    #
    # Created when absent: a host that has never had a local fragment may not
    # have the directory at all (a node, 26-10-09). SYSUSERS_DIR is for tests.
    #
    local directory="${SYSUSERS_DIR:-/etc/sysusers.d}"
    install -d -m 755 "$directory"
    target="${directory}/$(basename "$fragment")"
    [[ -f "$fragment" ]] || die "missing ${fragment}"
    install_file "$target" root:root 644 "$(cat "$fragment")"
    systemd-sysusers "$target" || die "systemd-sysusers could not apply ${target}"
    log "  applied  ${target}"
}

#
# The answers file is optional (B302): without one the defaults in defaults.sh
# are the answers, and with one they fill in only what it leaves unset.
#
# The file is shell, so a typo is a syntax error rather than a silently empty
# variable, and a name the installer holds read-only (an account name) is
# refused. It is sourced in a subshell first to check exactly that, and the
# shell's own first line is the reason given.
#
load_answers() {
    local file="${1:-}" said
    # "-" stands for no file, for the steps that take a second argument.
    if [[ -z "$file" || "$file" == - ]]; then
        default_answers
        return
    fi
    file="$(caller_path "$file")"
    [[ -r "$file" ]] || die "answers file not readable: $file"
    # shellcheck disable=SC1090
    said="$( ( set -e; source "$file" ) 2>&1 >/dev/null )" \
        || die "answers file cannot be read: ${file}${said:+: ${said%%$'\n'*}}"
    # shellcheck disable=SC1090
    source "$file"
    default_answers
}

#
# The manager's defaults (defaults.sh), which lib.sh sources. A node has none:
# what its step reads it reads with a fallback of its own, and the node
# package does not carry the file - a change to a manager default asked every
# node to prepare again (R2 26-10-26, F10).
#
default_answers() {
    if declare -F apply_default_answers >/dev/null; then
        apply_default_answers
    fi
}

require_vars() {
    local name
    for name in "$@"; do
        [[ -n "${!name:-}" ]] || die "${name} is not set in the answers file"
    done
}

#
# Refuse a symbolic link where a step is about to chown or chmod a file in a
# directory an account owns or owned: both follow the link (5-14).
#
refuse_link() {
    local path
    for path; do
        [[ ! -L "$path" ]] || die "${path} is a symbolic link; refusing to change what it points at"
    done
}

#
# The home of an account reached only through forced commands: the nodes' on
# the manager, the manager's on a node. The account owns nothing in it. sshd
# accepts an authorized_keys owned by root as readily as one owned by the
# account, and a file the account cannot write is the difference between a
# forced command and a suggestion. The same goes for the home itself - an
# account that owns it could replace .ssh wholesale - and for the shell's
# dotfiles: Debian's bash sources ~/.bashrc for a command it runs on behalf of
# sshd, so a .bashrc the account could write would run before the forced
# command does.
#
# Every change is made to the path itself, never through a link: a link the
# account left in its home would have root change what it points at (review
# 26-10-24, 10-01 and 10-02). Such a link stops the step.
#
ensure_forced_home() {
    local user="$1" empty_note="$2"
    local home="/home/${user}"
    ensure_dir "$home" root:root 755
    local entry
    while IFS= read -r -d '' entry; do
        refuse_link "$entry"
        chown root:root "$entry"
        log "  claimed  ${entry}  (now root's; the account owns nothing in its home)"
    done < <(find "$home" -mindepth 1 -maxdepth 1 ! -name .ssh ! -user root -print0)
    ensure_dir "${home}/.ssh" root:root 755
    local keys="${home}/.ssh/authorized_keys"
    refuse_link "$keys"
    if [[ ! -f "$keys" ]]; then
        install -o root -g root -m 644 /dev/null "$keys"
        log "  created  ${keys}  (${empty_note})"
    else
        chown root:root "$keys"
        chmod 644 "$keys"
        log "  ok       ${keys}"
    fi
}

cluster_value() {
    local prefix="$1" cluster="$2" var
    #
    # A cluster ID may hold a hyphen, which no shell variable name may: the
    # answer for cluster `edge-a` is NODE_PATH_edge_a.
    #
    var="${prefix}_${cluster//-/_}"
    echo "${!var:-}"
}

#
# The engine's CLUSTER_ID (config.py), held to it by a test: a cluster the
# interface may create, a step on the node must accept (Fas 18 finding 55).
# And its `file_separator_free`: no `--`, no `-` at the end, which the traffic
# collector files a node's data by (review 2026-10-30, E4).
#
valid_id() {
    [[ "$1" =~ ^[a-z][a-z0-9-]{0,62}$ ]] && separator_free "$1"
}

separator_free() {
    [[ "$1" != *--* && "$1" != *- ]]
}

# shellcheck disable=SC2034  # read by the steps that source this file
ID_RULE="lowercase letters, digits and hyphens, starting with a letter, with no '--' and no '-' at the end"

#
# Create a directory with an exact owner and mode, or correct one that exists.
# Reported either way, because "already correct" and "just fixed" are different
# facts to an operator reading the output.
#
ensure_dir() {
    local path="$1" owner="$2" mode="$3"
    #
    # Never through a link: chown and chmod follow one, and a directory an
    # account could replace would hand it whatever the link names (review
    # 2026-10-22, 5-14).
    #
    [[ ! -L "$path" ]] || die "${path} is a symbolic link; refusing to change what it points at"
    if [[ -d "$path" ]]; then
        local current
        current="$(stat -c '%U:%G %a' "$path")"
        if [[ "$current" == "${owner} ${mode}" ]]; then
            log "  ok       ${path}"
            return
        fi
        chown "$owner" "$path"
        chmod "$mode" "$path"
        log "  fixed    ${path}  (was ${current})"
        return
    fi
    mkdir -p "$path"
    chown "$owner" "$path"
    chmod "$mode" "$path"
    log "  created  ${path}"
}

#
# True when PATH is still exactly the configuration file PACKAGE installed:
# dpkg records each conffile's MD5, and nothing else could have written those
# bytes. A file somebody changed is theirs and stays where it is.
#
is_packaged_conffile() {
    local package="$1" path="$2" recorded
    recorded="$(dpkg-query -W -f='${Conffiles}\n' "$package" 2>/dev/null \
        | awk -v path="$path" '$1 == path { if (!done) print $2; done = 1 }')"
    [[ -n "$recorded" && -f "$path" && ! -L "$path" ]] \
        && [[ "$(md5sum < "$path" | cut -d' ' -f1)" == "$recorded" ]]
}

#
# An empty directory that dpkg records as the package's own - nothing a person
# put there.
#
is_packaged_empty_dir() {
    local package="$1" path="$2"
    [[ -d "$path" && ! -L "$path" && -z "$(ls -A "$path")" ]] || return 1
    dpkg-query -S "$path" 2>/dev/null \
        | awk -v path="$path" -v package="$package" -F': ' '
            $2 == path { n = split($1, owners, ", "); for (i = 1; i <= n; i++) if (owners[i] == package) found = 1 }
            END { exit !found }'
}

ensure_group() {
    local group="$1"
    if getent group "$group" >/dev/null; then
        log "  ok       group ${group}"
    else
        groupadd --system "$group"
        log "  created  group ${group}"
    fi
}

#
# Rollback copies, `<file>.replaced-<yyyymmdd-hhmmss>`, are kept for
# REPLACED_KEEP_DAYS and then removed by the next step that writes the same
# file - the only time a new one appears, so nothing else has to run for it.
# The newest copy of each file always stays, however old: a file that is
# rarely changed keeps the version before its last change. The age is the
# time in the name, not the file's own: `cp -a` keeps the original's mtime.
#
REPLACED_KEEP_DAYS=30

prune_replaced() {
    local path="$1" cutoff index
    local -a copies
    cutoff="$(date -d "-${REPLACED_KEEP_DAYS} days" +%Y%m%d-%H%M%S)"
    mapfile -t copies < <(
        compgen -G "${path}.replaced-[0-9][0-9][0-9][0-9][0-9][0-9][0-9][0-9]-[0-9][0-9][0-9][0-9][0-9][0-9]" \
            | LC_ALL=C sort
    )
    for ((index = 0; index < ${#copies[@]} - 1; index++)); do
        [[ "${copies[index]##*.replaced-}" < "$cutoff" ]] || continue
        rm -f -- "${copies[index]}"
        log "  pruned   ${copies[index]}"
    done
}

#
# Write a file only if its content would change, so reruns do not churn
# timestamps and so the output says something true.
#
install_file() {
    local path="$1" owner="$2" mode="$3" content="$4"
    if [[ -f "$path" ]] && [[ "$(cat "$path")" == "$content" ]]; then
        chown "$owner" "$path"
        chmod "$mode" "$path"
        log "  ok       ${path}"
        prune_replaced "$path"
        return
    fi
    [[ -f "$path" ]] && cp -a "$path" "${path}.replaced-$(date +%Y%m%d-%H%M%S)"
    # A fresh machine may not have the directory yet (/etc/haprion on a new
    # node, Fas 18 finding 22); the caller's own ensure_dir, where there is
    # one, still sets what it should be.
    [[ -d "${path%/*}" ]] || ensure_dir "${path%/*}" root:root 755
    printf '%s\n' "$content" > "$path"
    chown "$owner" "$path"
    chmod "$mode" "$path"
    log "  written  ${path}"
    prune_replaced "$path"
}

#
# dnsdist, from PowerDNS's own repository (B249): what serves a dns listener on
# the nodes, and what validates one on the manager. The key ships with the
# product beside this file and a test holds it to its fingerprint,
# 9FAA A557 7E8F CF62 093D  036C 1B0C 6205 FD38 0FBB; it is never fetched here.
# The file names are PowerDNS's own instructions', so a host where someone
# followed them by hand is taken over rather than given a second source.
#
# `mask` keeps the service from ever starting - the manager runs only the
# binary. Without it the node's drop-in decides (see 04-node-prepare).
#
DNSDIST_KEYRING="/etc/apt/keyrings/dnsdist-21-pub.asc"
DNSDIST_HOST="repo.powerdns.com"

#
# PowerDNS's source line for this distribution's dnsdist 2.1 series.
#
dnsdist_line() {
    local id codename keyring="${1:-$DNSDIST_KEYRING}"
    id="$(sed -n 's/^ID="\{0,1\}\([^"]*\)"\{0,1\}$/\1/p' "$OS_RELEASE")"
    codename="$(sed -n 's/^VERSION_CODENAME="\{0,1\}\([^"]*\)"\{0,1\}$/\1/p' "$OS_RELEASE")"
    echo "deb [signed-by=${keyring}] https://${DNSDIST_HOST}/${id} ${codename}-dnsdist-21 main"
}
#
# Wait for the package lock rather than fail on it: Ubuntu's unattended
# upgrades hold it for minutes at a time, and a node preparation that stopped
# on it left the node half-way (26-10-08). Ten minutes, then the error
# as before. apt 3.2's `DPkg::Lock::Timeout`, for `apt-get install`.
#
APT_LOCK_SECONDS=600
APT_LOCK_PAUSE=10
APT_WAIT=(-o "DPkg::Lock::Timeout=${APT_LOCK_SECONDS}")

#
# `apt-get update` takes the lists lock, which `DPkg::Lock::Timeout` does not
# cover: apt 3.2 gives up on it at once (measured 26-10-08). It is the lock
# Ubuntu's daily apt run holds on a fresh VM's first boot, so the update is
# asked again while the lock is all that stops it, as long as an install waits.
#
apt_update() {
    local started=$SECONDS output
    while true; do
        if output="$(apt-get -o Acquire::Retries=3 update -q 2>&1)"; then
            return 0
        fi
        if [[ "$output" != *"Could not get lock"* ]] || (( SECONDS - started >= APT_LOCK_SECONDS )); then
            printf '%s\n' "$output" >&2
            return 1
        fi
        sleep "$APT_LOCK_PAUSE"
    done
}
#
# What apt would install. A source that did not answer leaves `apt-get update`
# successful with a warning and the distribution's own, older package the
# candidate (apt 3.2, a 503 from Launchpad, 26-10-21): installing it and
# refusing it afterwards left the older one on the machine. Asked first.
#
apt_candidate() {
    LC_ALL=C apt-cache policy "$1" 2>/dev/null | sed -n 's/^  Candidate: //p'
}

ensure_dnsdist() {
    local hold="${1:-}" id codename version candidate
    id="$(sed -n 's/^ID="\{0,1\}\([^"]*\)"\{0,1\}$/\1/p' "$OS_RELEASE")"
    codename="$(sed -n 's/^VERSION_CODENAME="\{0,1\}\([^"]*\)"\{0,1\}$/\1/p' "$OS_RELEASE")"
    case "${id}/${codename}" in
        ubuntu/resolute|debian/trixie) ;;
        *) die "dnsdist: ${id} ${codename} is not a supported distribution (Ubuntu 26.04, Debian 13)" ;;
    esac
    install -d -o root -g root -m 755 /etc/apt/keyrings
    install_file "$DNSDIST_KEYRING" root:root 644 "$(cat ./apt-keys/powerdns-dnsdist.asc)"
    install_file /etc/apt/sources.list.d/pdns.list root:root 644 "$(dnsdist_line)"
    #
    # dnsdist from PowerDNS, and nothing else from it: a source this machine
    # trusts for one package could otherwise offer a newer version of any
    # other, and apt would take it (review 2026-10-22, 5-15). Measured with
    # apt-cache policy against the real source: dnsdist 600 in either order.
    #
    install_file /etc/apt/preferences.d/dnsdist-21 root:root 644 \
        "$(printf 'Package: dnsdist*\nPin: origin repo.powerdns.com\nPin-Priority: 600\n\nPackage: *\nPin: origin repo.powerdns.com\nPin-Priority: 100')"
    if [[ "$hold" == mask ]]; then
        systemctl mask --quiet dnsdist.service
        log "  masked   dnsdist.service (the binary validates; nothing here serves dns)"
    fi
    apt_update || die "dnsdist: apt-get update failed"
    candidate="$(apt_candidate dnsdist)"
    [[ "$candidate" == 2.1.* ]] \
        || die "dnsdist: repo.powerdns.com offers no 2.1 (apt would install '${candidate:-nothing}');" \
               "check that this machine reaches it, then run this step again"
    DEBIAN_FRONTEND=noninteractive apt-get "${APT_WAIT[@]}" install -y -q dnsdist >/dev/null \
        || die "dnsdist: the package could not be installed"
    version="$(dnsdist --version 2>/dev/null | awk 'NR == 1')"
    [[ "$version" == "dnsdist 2.1."* ]] || die "dnsdist: expected the 2.1 series, found '${version}'"
    log "  ok       ${version%% (*}"
}

#
# HAProxy from its maintainer's repository, on the branch the product is built
# for: what the configuration it generates needs (shm-stats-file, among
# others), and what the distributions' own packages are older than - Debian 13
# ships 3.0, Ubuntu 26.04 3.2 (Fas 18, 26-10-15). The same key, source and pin
# a restored node gets, from `haproxy_repository.repository_files`; a test
# holds the two to the same bytes.
#
# Only where HAProxy is older than the floor. A host that already runs it,
# from whatever source a person chose, is left exactly as it is: keeping
# HAProxy current stays with the operator (the manual's "Keeping HAProxy
# current"). And on a node, only while it serves no release - an upgrade
# restarts the data plane, which this step never does to live traffic.
#
# The floor is the oldest release the generated configuration is written for,
# patch level included: 3.4.8 is the first that carries a backend's own
# counters across a reload (haproxy/haproxy#3527), and every backend has a
# GUID again (26-12-04). `haproxy_versions.FLOOR` is the one source; a test
# holds this line, the manager's validator and the documents to it.
#
# The branch - the repository's name for it - is what a machine without a
# HAProxy of a supported branch gets, `haproxy_versions.BRANCH`. A machine on
# the floor's branch and below the floor is brought up on that branch
# (`haproxy_branch`): a step installs no other branch. A machine in service is
# moved by move_haproxy_branch.
#
HAPROXY_FLOOR="3.4.8"
HAPROXY_BRANCH="3.5"
OS_RELEASE="${OS_RELEASE:-/etc/os-release}"
HAPROXY_CURRENT="${HAPROXY_CURRENT:-/etc/haproxy/current}"

haproxy_key() {
    local name="$1" found
    for found in "./apt-keys/${name}" "../src/haprion/apt-keys/${name}"; do
        [[ -r "$found" ]] && { echo "$found"; return 0; }
    done
    die "HAProxy: the repository key ${name} is not beside this step"
}

#
# systemd-run asks systemd over the system bus: the manager's candidate
# sandbox and a node restore's timed rollback both start that way. The bus
# the packages bring is not started until the next boot (measured on Debian
# 13, 26-10-15: dbus.socket static and inactive after apt installed it).
#
ensure_system_bus() {
    if systemctl is-active --quiet dbus.socket || systemctl is-active --quiet dbus.service; then
        log "  ok       the system bus"
        return
    fi
    systemctl start dbus.socket
    log "  started  the system bus"
}

#
# The newest HAProxy of the branch, at or above the floor, this machine can install. A repository can
# publish a build its distribution cannot take: haproxy.debian.net's
# 3.4.9-1~bpo13+1 for Debian 13 asked for libpcre2-8-0 10.47 while trixie had
# 10.46 (26-11-28), and apt refused the install outright. So apt is asked
# first, with `-s`, which changes nothing: the candidate when it can be
# installed, otherwise the newest older version of the same branch that can.
# Nothing is held or pinned to it - the next `apt upgrade` takes the candidate
# as soon as the repository mends it. Empty when none can be installed.
#
haproxy_installable() {
    local candidate="$1" version best=""
    if LC_ALL=C apt-get "${APT_WAIT[@]}" -s -q install haproxy >/dev/null 2>&1; then
        echo "$candidate"
        return 0
    fi
    while read -r version; do
        [[ -n "$version" ]] || continue
        dpkg --compare-versions "$version" ge "${HAPROXY_FLOOR}~" || continue
        dpkg --compare-versions "$version" lt "$candidate" || continue
        [[ -z "$best" ]] || dpkg --compare-versions "$version" gt "$best" || continue
        if LC_ALL=C apt-get "${APT_WAIT[@]}" -s -q install "haproxy=${version}" >/dev/null 2>&1; then
            best="$version"
        fi
    done < <(LC_ALL=C apt-cache madison haproxy | awk -F'|' '{ gsub(/[[:space:]]/, "", $2); print $2 }')
    echo "$best"
}

#
# What apt says against installing the candidate: its own lines, for the step's
# warning or error.
#
haproxy_refusal() {
    LC_ALL=C apt-get "${APT_WAIT[@]}" -s -q install haproxy 2>&1 | sed -n 's/^E: //p; s/^ *[0-9][0-9]*\. //p' | awk 'NR <= 6'
}

#
# The branch this machine's HAProxy comes from: the floor's when it runs that
# branch already, otherwise the one new installations get. The installed version
# when the caller has read it, as for haproxy_wanted.
#
haproxy_branch() {
    local installed
    if (( $# )); then
        installed="$1"
    else
        installed="$(dpkg-query -W -f='${Version}' haproxy 2>/dev/null || true)"
    fi
    if [[ "$installed" == "${HAPROXY_FLOOR%.*}."* ]]; then
        echo "${HAPROXY_FLOOR%.*}"
    else
        echo "$HAPROXY_BRANCH"
    fi
}

#
# The maintainer's repository for this distribution, in five globals ensure_haproxy
# writes and probe_sources asks: HAPROXY_KEY (the file beside the steps),
# HAPROXY_URI, HAPROXY_SUITE, HAPROXY_PIN and HAPROXY_FROM, the branch,
# which names the source and pin files. Non-zero for a distribution that
# has none, with only HAPROXY_DISTRIBUTION set, to name it.
#
haproxy_source() {
    haproxy_repository "$(haproxy_branch "$@")"
}

# The same five for a branch named by the caller.
haproxy_repository() {
    local id codename branch="$1"
    HAPROXY_FROM="$branch"
    id="$(sed -n 's/^ID="\{0,1\}\([^"]*\)"\{0,1\}$/\1/p' "$OS_RELEASE")"
    codename="$(sed -n 's/^VERSION_CODENAME="\{0,1\}\([^"]*\)"\{0,1\}$/\1/p' "$OS_RELEASE")"
    HAPROXY_DISTRIBUTION="${id} ${codename}"
    case "${id}/${codename}" in
        ubuntu/resolute)
            HAPROXY_KEY="haproxy-ubuntu-ppa.asc"
            HAPROXY_URI="https://ppa.launchpadcontent.net/vbernat/haproxy-${branch}/ubuntu"
            HAPROXY_SUITE="${codename}"
            #
            # HAProxy from the PPA, and nothing else from it (5-15). The
            # origin is the PPA's Release file's own (`LP-PPA-vbernat-haproxy-3.5`).
            #
            HAPROXY_PIN="$(printf 'Package: haproxy*\nPin: release o=LP-PPA-vbernat-haproxy-%s\nPin-Priority: 600\n\nPackage: *\nPin: release o=LP-PPA-vbernat-haproxy-%s\nPin-Priority: 100' \
                "$branch" "$branch")" ;;
        debian/trixie)
            HAPROXY_KEY="haproxy-debian-net.asc"
            HAPROXY_URI="https://haproxy.debian.net"
            HAPROXY_SUITE="${codename}-backports-${branch}"
            #
            # haproxy.debian.net marks its suites NotAutomatic; without the pin
            # APT keeps Debian's own older HAProxy.
            #
            HAPROXY_PIN="$(printf 'Package: haproxy*\nPin: release o=PPA-haproxy,n=%s\nPin-Priority: 600' "$HAPROXY_SUITE")" ;;
        *) return 1 ;;
    esac
}

# The source file's text for the repository haproxy_repository named last.
haproxy_source_text() {
    printf 'Types: deb\nURIs: %s\nSuites: %s\nComponents: main\nSigned-By: %s' \
        "$HAPROXY_URI" "$HAPROXY_SUITE" "/etc/apt/keyrings/${HAPROXY_KEY}"
}

ensure_haproxy() {
    local role="${1:-}" installed key keyring uri pin release candidate version
    installed="$(dpkg-query -W -f='${Version}' haproxy 2>/dev/null || true)"
    if ! haproxy_wanted "$installed"; then
        log "  ok       haproxy ${installed}"
        return 0
    fi
    if [[ "$role" == node ]]; then
        release="$(readlink -e "$HAPROXY_CURRENT" 2>/dev/null || true)"
        if [[ -n "$release" && "${release##*/}" != 00000000-000000 ]]; then
            fail "HAProxy ${installed:-(none)} is older than ${HAPROXY_FLOOR}, and this node serves a release" \
                 "upgrading it restarts HAProxy, which this step does not do to a node carrying traffic" \
                 "upgrade HAProxy to ${HAPROXY_FLOOR} or newer in a maintenance window, then run this step again"
        fi
    fi
    haproxy_source "$installed" \
        || die "HAProxy: ${HAPROXY_DISTRIBUTION} is not a supported distribution (Ubuntu 26.04, Debian 13)"
    key="$HAPROXY_KEY" uri="$HAPROXY_URI" pin="$HAPROXY_PIN"
    keyring="/etc/apt/keyrings/${key}"
    install -d -o root -g root -m 755 /etc/apt/keyrings
    install_file "$keyring" root:root 644 "$(cat "$(haproxy_key "$key")")"
    install_file "/etc/apt/sources.list.d/haproxy-${HAPROXY_FROM}.sources" root:root 644 \
        "$(haproxy_source_text)"
    [[ -z "$pin" ]] \
        || install_file "/etc/apt/preferences.d/haproxy-${HAPROXY_FROM}.pref" root:root 644 "$pin"
    apt_update || die "HAProxy: apt-get update failed"
    candidate="$(apt_candidate haproxy)"
    if [[ -z "$candidate" || "$candidate" == "(none)" ]] \
        || ! dpkg --compare-versions "$candidate" ge "${HAPROXY_FLOOR}~"; then
        die "HAProxy: ${uri} offers no ${HAPROXY_FLOOR} or newer (apt would install '${candidate:-nothing}');" \
            "check that this machine reaches it, then run this step again"
    fi
    version="$(haproxy_installable "$candidate")"
    if [[ -z "$version" ]]; then
        fail "HAProxy: ${uri} offers ${candidate}, and neither it nor an older one from ${HAPROXY_FLOOR} on can be installed here" \
             "$(haproxy_refusal)" \
             "the repository has published a build this distribution cannot take; run this step again once it is mended"
    fi
    if [[ "$version" != "$candidate" ]]; then
        warn "HAProxy ${candidate} from ${uri} cannot be installed here, so ${version} is: $(haproxy_refusal | tr '\n' ' ')" \
             "- apt upgrade takes ${candidate} once the repository mends it"
    fi
    #
    # `confold`: a node's haproxy.cfg is a link into the release by now, which
    # dpkg reads as a changed configuration file and would otherwise ask about.
    #
    DEBIAN_FRONTEND=noninteractive apt-get "${APT_WAIT[@]}" \
        -o Dpkg::Options::=--force-confdef -o Dpkg::Options::=--force-confold \
        install -y -q "haproxy=${version}" >/dev/null \
        || die "HAProxy: the package could not be installed from ${uri}"
    installed="$(dpkg-query -W -f='${Version}' haproxy 2>/dev/null || true)"
    dpkg --compare-versions "$installed" ge "${HAPROXY_FLOOR}~" \
        || die "HAProxy: expected ${HAPROXY_FLOOR} or newer, found '${installed}'"
    log "  ok       haproxy ${installed} (from ${uri})"
    #
    # A running HAProxy keeps the command line it was started with, and its
    # reload runs that again: Debian's older unit reads no conf.d, so after
    # the upgrade no release's frontend was ever loaded (measured 26-10-15 in
    # the install test). Nothing is served here yet (above): started again,
    # from the new unit.
    #
    systemctl daemon-reload
    if systemctl is-active --quiet haproxy; then
        systemctl restart haproxy
        log "  restarted haproxy from the new package's unit"
    fi
}

#
# The repository moved from the floor's branch to HAPROXY_BRANCH (26-12-25).
# Nothing is installed here, and HAProxy is not touched. Only from
# move_haproxy_branch, which installs next: a repository moved earlier lets any `apt upgrade` take
# the new branch out of turn, the manager's before the nodes'.
#
# Only Haprion's own files, byte for byte: a source or a pin somebody has
# changed is that person's choice of branch, and is left with a line that says
# so. A missing pin is taken as Haprion's: Ubuntu's had none before 26-10-23.
#
# On a node (`node`), only when the release in service has what the new branch
# needs: HAProxy 3.5 finds the traffic log's socket by the release's `chroot`
# line, which an older release may lack. A new version of the cluster brings it.
#
# The new files are written before the old ones go, each in one move, so a run
# cut short leaves apt with a source and the next run finishes. Non-zero when a
# file could not be written. Called in a condition, where `set -e` does not
# reach: every step says itself what a failure does.
#
# Empty but in a test, which gives a directory of its own.
APT_ROOT="${APT_ROOT:-}"
follow_haproxy_branch() {
    local role="${1:-}" from="${HAPROXY_FLOOR%.*}" key source pin old_source old_pin
    old_source="${APT_ROOT}/etc/apt/sources.list.d/haproxy-${from}.sources"
    old_pin="${APT_ROOT}/etc/apt/preferences.d/haproxy-${from}.pref"
    [[ "$from" != "$HAPROXY_BRANCH" ]] || return 0
    [[ -e "$old_source" ]] || return 0
    haproxy_repository "$from" || return 0
    if ! haproxy_file_is "$old_source" "$(haproxy_source_text)" \
        || { [[ -e "$old_pin" ]] && ! haproxy_file_is "$old_pin" "$HAPROXY_PIN"; }; then
        log "  kept     HAProxy ${from}: ${old_source} or its pin was changed by hand"
        return 0
    fi
    if [[ "$role" == node ]] && ! release_takes_haproxy_branch; then
        haproxy_waits_for_release
        return 0
    fi
    haproxy_repository "$HAPROXY_BRANCH" || return 0
    source="${APT_ROOT}/etc/apt/sources.list.d/haproxy-${HAPROXY_BRANCH}.sources"
    pin="${APT_ROOT}/etc/apt/preferences.d/haproxy-${HAPROXY_BRANCH}.pref"
    if { [[ -e "$source" ]] && ! haproxy_file_is "$source" "$(haproxy_source_text)"; } \
        || { [[ -e "$pin" ]] && ! haproxy_file_is "$pin" "$HAPROXY_PIN"; }; then
        log "  kept     HAProxy ${from}: ${source} or its pin is there already and is not Haprion's"
        return 0
    fi
    key="$(haproxy_key "$HAPROXY_KEY")" || return 1
    write_apt_file "${APT_ROOT}/etc/apt/keyrings/${HAPROXY_KEY}" "$(cat "$key")" || return 1
    write_apt_file "$pin" "$HAPROXY_PIN" || return 1
    write_apt_file "$source" "$(haproxy_source_text)" || return 1
    rm -f "$old_source" "$old_pin" || return 1
    log "  changed  HAProxy's repository from ${from} to ${HAPROXY_BRANCH}"
}

#
# The files of the branch before again, when the machine did not take the new
# one: left in place, the new repository let the next `apt upgrade` install the
# very package that refused the configuration. Only Haprion's own files: a pin
# of the old branch that is there already is somebody's, or is the same.
#
haproxy_branch_back() {
    local from="${HAPROXY_FLOOR%.*}" lists="${APT_ROOT}/etc/apt/sources.list.d" pins="${APT_ROOT}/etc/apt/preferences.d"
    haproxy_repository "$HAPROXY_BRANCH" || return 0
    haproxy_file_is "${lists}/haproxy-${HAPROXY_BRANCH}.sources" "$(haproxy_source_text)" \
        && haproxy_file_is "${pins}/haproxy-${HAPROXY_BRANCH}.pref" "$HAPROXY_PIN" || return 0
    haproxy_repository "$from" || return 0
    if { [[ -e "${pins}/haproxy-${from}.pref" ]] || write_apt_file "${pins}/haproxy-${from}.pref" "$HAPROXY_PIN"; } \
        && write_apt_file "${lists}/haproxy-${from}.sources" "$(haproxy_source_text)" \
        && rm -f "${lists}/haproxy-${HAPROXY_BRANCH}.sources" "${pins}/haproxy-${HAPROXY_BRANCH}.pref"; then
        log "  kept     HAProxy's repository of ${from}, until ${HAPROXY_BRANCH} is taken"
    else
        warn "HAProxy's repository of ${from} could not be put back; an apt upgrade takes ${HAPROXY_BRANCH}"
    fi
}

#
# A machine in service moved to the new branch, its repository and HAProxy in
# one (26-12-25), so that nobody runs `apt upgrade` a second time: a node as the
# last part of its deploy (haprion-pull-deploy), the manager from
# platform/take-haproxy-branch once every node has. The deploy visits the nodes
# one at a time, the one with the virtual address last, and goes on only from a
# node that answers.
#
# The new HAProxy reads the configuration in service before it is installed:
# the package is unpacked beside the system and its own binary asked. Refused,
# the machine keeps the HAProxy and the repository it has. The package itself
# reloads HAProxy, so open connections finish on the old process.
#
# 0 when the machine runs the branch or keeps the old one for a reason that is
# said; 1 when HAProxy does not run afterwards, which stops the deploy.
#
# The manager gives a node's deploy 300 s, so nothing here waits as long as a
# setup step does: what only reads is stopped after a minute, and the install
# waits half of one for apt's lock and takes the very file that was tried.
#
HAPROXY_ETC="${HAPROXY_ETC:-/etc/haproxy}"
HAPROXY_PROC="${HAPROXY_PROC:-/proc}"
move_haproxy_branch() {
    local role="${1:-}" installed work status=0
    installed="$(dpkg-query -W -f='${Version}' haproxy 2>/dev/null || true)"
    [[ -n "$installed" ]] || return 0
    if ! dpkg --compare-versions "$installed" lt "${HAPROXY_BRANCH}~"; then
        haproxy_process_follows "$installed" "$role"
        return
    fi
    if ! follow_haproxy_branch "$role"; then
        warn "HAProxy's repository could not be changed; it will be tried again"
        return 0
    fi
    # Still there: somebody's own choice, or a release to wait for, and it said which.
    [[ ! -e "${APT_ROOT}/etc/apt/sources.list.d/haproxy-${HAPROXY_FLOOR%.*}.sources" ]] || return 0
    [[ -e "${APT_ROOT}/etc/apt/sources.list.d/haproxy-${HAPROXY_BRANCH}.sources" ]] || return 0
    if [[ "$role" == node ]] && ! release_takes_haproxy_branch; then
        haproxy_waits_for_release
        haproxy_branch_back
        return 0
    fi
    if ! work="$(mktemp -d)"; then
        warn "HAProxy stays on ${installed}: no temporary directory could be made; it will be tried again"
        haproxy_branch_back
        return 0
    fi
    # apt reads the file as _apt, which has to reach the directory.
    chmod 755 "$work"
    take_haproxy_branch "$work" "$installed" || status=1
    rm -rf "$work"
    installed="$(dpkg-query -W -f='${Version}' haproxy 2>/dev/null || true)"
    ! dpkg --compare-versions "$installed" lt "${HAPROXY_BRANCH}~" || haproxy_branch_back
    return "$status"
}

# The branch's newest package downloaded to `work`, tried against the configuration in service, and installed.
take_haproxy_branch() {
    local work="$1" installed="$2" version refused ran=0
    local -a files=(-f "${HAPROXY_ETC}/haproxy.cfg")
    if ! timeout 60 apt-get update -q >/dev/null 2>&1; then
        warn "HAProxy stays on ${installed}: apt-get update failed; it will be tried again"
        return 0
    fi
    version="$(haproxy_installable "$(apt_candidate haproxy)")"
    if [[ -z "$version" ]] || ! dpkg --compare-versions "$version" ge "${HAPROXY_BRANCH}~"; then
        warn "HAProxy stays on ${installed}: no ${HAPROXY_BRANCH} can be installed here; it will be tried again"
        return 0
    fi
    if ! ( cd "$work" && timeout 60 apt-get -q download "haproxy=${version}" >/dev/null 2>&1 \
            && mv ./haproxy_*.deb haproxy.deb && dpkg-deb -x haproxy.deb unpacked ); then
        warn "HAProxy stays on ${installed}: ${version} could not be downloaded; it will be tried again"
        return 0
    fi
    # A manager has no conf.d, and need not run HAProxy at all: then no
    # configuration is in service, and the package's own names no listener,
    # which HAProxy answers with a failure.
    [[ ! -d "${HAPROXY_ETC}/conf.d" ]] || files+=(-f "${HAPROXY_ETC}/conf.d")
    ! systemctl is-active --quiet haproxy || ran=1
    if (( ran )) && ! refused="$("$work/unpacked/usr/sbin/haproxy" -c -q "${files[@]}" 2>&1)"; then
        warn "HAProxy stays on ${installed}: ${version} refuses the configuration in service: ${refused}"
        return 0
    fi
    if DEBIAN_FRONTEND=noninteractive apt-get -o DPkg::Lock::Timeout=30 \
            -o Dpkg::Options::=--force-confdef -o Dpkg::Options::=--force-confold \
            install -y -q --only-upgrade "$work/haproxy.deb" >/dev/null 2>&1; then
        log "  ok       haproxy ${version}, it was ${installed}"
    else
        warn "HAProxy ${version} could not be installed; it will be tried again"
    fi
    (( ran == 0 )) || haproxy_runs "$version"
}

haproxy_runs() {
    systemctl is-active --quiet haproxy && return 0
    echo "ERROR: HAProxy does not run after the upgrade to $1" >&2
    return 1
}

#
# The package is of the branch and the process is not: the reload the package
# asks for failed or was held back. The status names the process, so without
# this every deploy visited the node and nothing moved. The unit's reload checks
# the configuration first, and the node's drop-in puts drain back after it. On
# a node only with a release the branch can log from, as the move itself.
#
haproxy_process_follows() {
    local pid running
    systemctl is-active --quiet haproxy || return 0
    pid="$(systemctl show haproxy -p MainPID --value)"
    running="$("${HAPROXY_PROC}/${pid}/exe" -v 2>/dev/null | sed -n '1s/^HAProxy version \([0-9.]*\).*/\1/p')" || true
    [[ -n "$running" ]] && dpkg --compare-versions "$running" lt "${HAPROXY_BRANCH}~" || return 0
    if [[ "${2:-}" == node ]] && ! release_takes_haproxy_branch; then
        haproxy_waits_for_release
        return 0
    fi
    if timeout 60 systemctl reload haproxy; then
        log "  ok       haproxy reloaded from ${running} to the installed $1"
    else
        warn "HAProxy ${running} still runs though $1 is installed: its reload failed; journalctl -u haproxy says why"
    fi
    haproxy_runs "$1"
}

haproxy_file_is() {
    [[ -f "$1" && "$(cat "$1")" == "$2" ]]
}

write_apt_file() {
    local path="$1" text="$2"
    ! haproxy_file_is "$path" "$text" || return 0
    install -d -m 755 "${path%/*}" || return 1
    # A name apt does not read, so half a file is never one.
    printf '%s\n' "$text" > "${path}.new" || return 1
    chmod 644 "${path}.new" || return 1
    mv -fT "${path}.new" "$path"
}

haproxy_waits_for_release() {
    log "  waiting  HAProxy ${HAPROXY_BRANCH}: the version in service has no chroot line; publish the cluster again and deploy it"
}

# No release yet, one with a `chroot` line, or one that logs no traffic.
release_takes_haproxy_branch() {
    local release
    release="$(readlink -e "$HAPROXY_CURRENT" 2>/dev/null)" || return 0
    if grep -rqsE '^[[:space:]]*chroot[[:space:]]' "$release/haproxy.cfg" "$release/conf.d"; then
        return 0
    fi
    ! grep -rqsE '^[[:space:]]*log[[:space:]].*profile[[:space:]]+mgd-traffic-json' \
        "$release/haproxy.cfg" "$release/conf.d"
}

#
# Whether the setup will fetch from a source: one predicate per source, which
# the step that installs from it asks too, so the probe cannot ask about a
# source the step does not use or miss one it does (review 26-12-04, P3-11).
#
# HAProxy: missing, or older than the floor. The installed version when the
# caller has read it already, so dpkg is asked once.
haproxy_wanted() {
    local installed
    if (( $# )); then
        installed="$1"
    else
        installed="$(dpkg-query -W -f='${Version}' haproxy 2>/dev/null || true)"
    fi
    [[ -z "$installed" ]] || ! dpkg --compare-versions "$installed" ge "${HAPROXY_FLOOR}~"
}
# dnsdist: not the 2.1 series. Asked by the probe alone: ensure_dnsdist runs its
# update either way, and with 2.1 installed a source that does not answer
# leaves it as it is, so only a machine without 2.1 needs the source to answer.
dnsdist_wanted() {
    [[ "$(dpkg-query -W -f='${Version}' dnsdist 2>/dev/null || true)" != 2.1.* ]]
}
#
# The PostgreSQL project's repository: no cluster at all, and no
# `postgresql-<PG_MAJOR>` in the lists the machine has - Debian 13's own stops
# at 17. platform/ensure-postgresql sets the repository up on the same answer.
#
PG_MAJOR=18
pgdg_wanted() {
    local candidate
    [[ -z "$(pg_lsclusters --no-header 2>/dev/null || true)" ]] || return 1
    candidate="$(apt_candidate "postgresql-${PG_MAJOR}")"
    [[ -z "$candidate" || "$candidate" == "(none)" ]]
}

#
# The package sources this machine's setup is about to fetch from, tried before
# it changes anything (26-12-04). A source that does not answer was found half
# way through: on the manager after the accounts, directories and repositories
# step 1 makes before HAProxy and dnsdist, on a node after its accounts. Only
# the sources the steps will fetch from, by the predicates above.
#
# Haprion's own source, where the machine has one, is asked too, but only for a
# note: no step fetches from it - the packages that carry the steps are already
# installed, and a node restore installs from its archive on purpose - so its
# silence says that updates will not arrive, not that the setup cannot go on.
#
# Asked with apt itself, so its proxy settings apply, against a source list and
# list directory of the probe's own: the machine's sources and lists are not
# touched. What each source offers is read from `apt-cache madison`.
#
# Each problem is three lines in PROBE_PROBLEMS - what, why, what to do - the
# shape of `fail` and haprion-setup's own problems; each note is one line in
# PROBE_NOTES.
#
HAPRION_SOURCE="${HAPRION_SOURCE:-/etc/apt/sources.list.d/haprion.sources}"
PGDG_KEYS="${PGDG_KEYS:-/usr/share/postgresql-common/pgdg}"
PROBE_PROBLEMS=()
PROBE_NOTES=()
PROBE_ASKED=0
PROBE_WORK=""

#
# The package that carries the steps on this machine, for advice about a file
# missing from beside them.
#
probe_carrier() {
    if [[ "$1" == node ]]; then echo haprion-node; else echo haprion-ui; fi
}

probe_sources() {
    local role="$1" key pgdg codename uris package rule kind offered found why version entry
    local wanted_text name saved_traps
    local -a probe_wanted=()
    PROBE_PROBLEMS=()
    PROBE_NOTES=()
    PROBE_ASKED=0
    PROBE_WORK="$(mktemp -d -t haprion-probe.XXXXXXXX)"
    #
    # Removed however the probe ends: returned, stopped by `die`, or
    # interrupted (review 26-12-04, P3-3). The caller's own traps, if it has
    # any, are put back afterwards.
    #
    saved_traps="$(trap -p EXIT INT TERM)"
    trap 'rm -rf -- "$PROBE_WORK"' EXIT
    trap 'exit 130' INT
    trap 'exit 143' TERM
    chmod 755 "$PROBE_WORK"
    mkdir -p "$PROBE_WORK/parts" "$PROBE_WORK/lists/partial" "$PROBE_WORK/cache" "$PROBE_WORK/preferences.d"
    #
    # apt's own settings - a proxy above all - as the machine has them, less
    # the hooks an update runs before and after (apt-news, command-not-found,
    # update-notifier, the update stamp), which would read or write the
    # machine's state. A file given with -c is read after all the others, so
    # its #clear wins (measured 26-12-04: a copied apt.conf.d did not).
    #
    printf '#clear APT::Update::Pre-Invoke;\n#clear APT::Update::Post-Invoke;\n#clear APT::Update::Post-Invoke-Success;\n' \
        > "$PROBE_WORK/probe.conf"
    #
    # apt fetches as _apt where it can; a lists directory it cannot write is
    # fetched as root with a warning.
    #
    chown _apt "$PROBE_WORK/lists/partial" 2>/dev/null || true
    codename="$(sed -n 's/^VERSION_CODENAME="\{0,1\}\([^"]*\)"\{0,1\}$/\1/p' "$OS_RELEASE")"

    if [[ -r "$HAPRION_SOURCE" ]]; then
        cp "$HAPRION_SOURCE" "$PROBE_WORK/parts/haprion.sources"
        uris="$(sed -n 's/^URIs:[[:space:]]*//p' "$HAPRION_SOURCE" | tr -s ' \t\n' '   ' | sed 's/^ //; s/ $//')"
        package=haprion-cli
        [[ "$role" == node ]] && package=haprion-node
        [[ -z "$uris" ]] || probe_wanted+=("${uris}|${package}|any|note")
    fi

    if haproxy_wanted && haproxy_source; then
        if key="$(haproxy_key "$HAPROXY_KEY" 2>/dev/null)" && [[ -r "$key" ]]; then
            printf 'Types: deb\nURIs: %s\nSuites: %s\nComponents: main\nSigned-By: %s\n' \
                "$HAPROXY_URI" "$HAPROXY_SUITE" "$(readlink -f "$key")" > "$PROBE_WORK/parts/haproxy.sources"
            probe_wanted+=("${HAPROXY_URI}|haproxy|floor|problem")
        else
            PROBE_PROBLEMS+=(
                "the HAProxy repository's key ${HAPROXY_KEY} is not beside the installation steps"
                "the steps check the repository against the key their package carries"
                "reinstall the package: apt install --reinstall $(probe_carrier "$role"), then run this again"
            )
        fi
    fi

    if dnsdist_wanted; then
        if [[ -r ./apt-keys/powerdns-dnsdist.asc ]]; then
            dnsdist_line "$(readlink -f ./apt-keys/powerdns-dnsdist.asc)" > "$PROBE_WORK/parts/dnsdist.list"
            probe_wanted+=("https://${DNSDIST_HOST}/|dnsdist|2.1|problem")
        else
            PROBE_PROBLEMS+=(
                "dnsdist's repository key powerdns-dnsdist.asc is not beside the installation steps"
                "the steps check the repository against the key their package carries"
                "reinstall the package: apt install --reinstall $(probe_carrier "$role"), then run this again"
            )
        fi
    fi

    #
    # Debian's only, as install.md's table says: on Ubuntu 26.04 the
    # distribution has 18, and lists that are merely empty before step 1's
    # update would otherwise ask a source the step never uses (re-review
    # 26-12-04).
    #
    if [[ "$role" == manager && "$codename" == trixie ]] && pgdg_wanted; then
        pgdg="${PGDG_KEYS}/apt.postgresql.org.asc"
        [[ -r "${PGDG_KEYS}/apt.postgresql.org.gpg" ]] && pgdg="${PGDG_KEYS}/apt.postgresql.org.gpg"
        printf 'Types: deb\nURIs: https://apt.postgresql.org/pub/repos/apt\nSuites: %s-pgdg\nComponents: main\nSigned-By: %s\n' \
            "$codename" "$pgdg" > "$PROBE_WORK/parts/pgdg.sources"
        probe_wanted+=("https://apt.postgresql.org/|postgresql-${PG_MAJOR}|any|problem")
    fi

    PROBE_ASKED=${#probe_wanted[@]}
    if (( PROBE_ASKED )); then
        local -a options=(
            -c "${PROBE_WORK}/probe.conf"
            -o "Dir::Etc::SourceList=/dev/null"
            -o "Dir::Etc::SourceParts=${PROBE_WORK}/parts"
            -o "Dir::Etc::Preferences=/dev/null"
            -o "Dir::Etc::PreferencesParts=${PROBE_WORK}/preferences.d"
            -o "Dir::State::Lists=${PROBE_WORK}/lists"
            -o "Dir::Cache=${PROBE_WORK}/cache"
        )
        #
        # Not apt_update: the lists lock it waits for is the machine's, and
        # this update takes the one in its own list directory.
        #
        LC_ALL=C apt-get "${APT_WAIT[@]}" "${options[@]}" -o Acquire::Retries=3 -q update >"$PROBE_WORK/update.log" 2>&1 || true
        for entry in "${probe_wanted[@]}"; do
            IFS='|' read -r uris package rule kind <<<"$entry"
            offered="$(LC_ALL=C apt-cache "${options[@]}" madison "$package" 2>/dev/null \
                | awk -F'|' -v uris="$uris" '
                    BEGIN { count = split(uris, wanted, " ") }
                    { for (i = 1; i <= count; i++) {
                          stem = wanted[i]; sub(/\/$/, "", stem)
                          if (index($3, stem)) { gsub(/[[:space:]]/, "", $2); print $2; next }
                      } }')"
            found=""
            while read -r version; do
                [[ -n "$version" ]] || continue
                case "$rule" in
                    any) found="$version" ;;
                    2.1) [[ "$version" == 2.1.* ]] && found="$version" ;;
                    floor) dpkg --compare-versions "$version" ge "${HAPROXY_FLOOR}~" && found="$version" ;;
                esac
                [[ -z "$found" ]] || break
            done <<<"$offered"
            [[ -n "$found" ]] && continue
            name="${uris%% *}"
            wanted_text="$package"
            [[ "$rule" == floor ]] && wanted_text="HAProxy ${HAPROXY_FLOOR} or newer"
            [[ "$rule" == 2.1 ]] && wanted_text="dnsdist 2.1"
            why="$(sed -n 's/^[EW]: //p' "$PROBE_WORK/update.log" \
                | { grep -F "${name%/}" || true; } | awk 'NR == 1')"
            if [[ "$kind" == note ]]; then
                PROBE_NOTES+=("${name} did not answer with ${package}, so updates of Haprion will not reach this machine from it${why:+ (${why})}")
            elif [[ -z "$offered" ]] && grep -qE 'NO_PUBKEY|signature|not signed|EXPKEYSIG|keyring' <<<"$why"; then
                PROBE_PROBLEMS+=(
                    "${name} answered, and apt could not check its signature"
                    "$why"
                    "the key beside the installation steps does not match the repository's: reinstall $(probe_carrier "$role"), then run this again"
                )
            elif [[ -z "$offered" ]]; then
                PROBE_PROBLEMS+=(
                    "${name} did not answer with ${wanted_text}"
                    "${why:-apt fetched no list from it}"
                    "check that this machine reaches ${name} (a firewall, a proxy in apt's settings, DNS), then run this again"
                )
            else
                PROBE_PROBLEMS+=(
                    "${name} offers no ${wanted_text}"
                    "it offers $(tr '\n' ' ' <<<"$offered" | sed 's/ $//')"
                    "run this again once the repository has it, or install ${wanted_text} from another source first"
                )
            fi
        done
    fi
    rm -rf -- "$PROBE_WORK"
    trap - EXIT INT TERM
    eval "$saved_traps"
}

#
# probe_sources for a step that stops on what it found: every problem in
# `fail`'s three parts, then the exit; a line that all answered otherwise.
#
require_sources() {
    local index
    probe_sources "$1"
    for index in "${!PROBE_NOTES[@]}"; do
        warn "${PROBE_NOTES[index]}"
    done
    if (( ${#PROBE_PROBLEMS[@]} == 0 )); then
        case "$PROBE_ASKED" in
            0) log "  ok       no package source needed" ;;
            1) log "  ok       1 package source answered" ;;
            *) log "  ok       ${PROBE_ASKED} package sources answered" ;;
        esac
        return 0
    fi
    for (( index = 0; index < ${#PROBE_PROBLEMS[@]}; index += 3 )); do
        echo "ERROR: ${PROBE_PROBLEMS[index]}" >&2
        echo "WHY: ${PROBE_PROBLEMS[index + 1]}" >&2
        echo "TODO: ${PROBE_PROBLEMS[index + 2]}" >&2
    done
    exit 1
}

#
# The manager's keys on a node (B317), one table for step 3, which prints them,
# step 4, which writes them, and the join, which is step 4 with the manager's
# answers: the purpose, the manager's key in step 3's answers, the node account
# the key reaches and the forced command it runs there. A node's answers carry
# each key as <PURPOSE>_PUBKEY. The node decides what a key may run; nothing
# the manager sends names a command.
#
# shellcheck disable=SC2034 # read by the steps that source this file
NODE_KEY_PURPOSES=(
    "DEPLOY CONFIG_DEPLOY_KEY TRIGGER_USER sudo -n /usr/sbin/haprion-pull-deploy"
    "CERT_DEPLOY CERT_DEPLOY_KEY TRIGGER_USER /usr/sbin/haprion-cert-trigger"
    "SERVER_STATE SERVER_STATE_KEY TRIGGER_USER /usr/sbin/haprion-server-state-trigger"
    "STATUS NODE_STATUS_KEY STATUS_USER sudo -n /usr/sbin/haprion-node-status --json"
    "PROBE NODE_PROBE_KEY STATUS_USER /usr/sbin/haprion-health-probe"
    "BACKUP NODE_BACKUP_KEY BACKUP_USER sudo -n /usr/sbin/haprion-state-export"
    "TRAFFIC_LOG TRAFFIC_COLLECTOR_KEY LOGREAD_USER /usr/sbin/haprion-traffic-log-read"
)
PUBKEY_PATTERN='^ssh-ed25519 [A-Za-z0-9+/]+=*$'

#
# Where the manager's keys may be used from (review 26-10-24, 10-05): its host
# and the IPv4 addresses that resolves to, as the manager binds the nodes'
# fetch keys to theirs (node_enrollment.pull_sources). sshd's UseDNS is off by
# default, so `from=` matches the connecting address and a name alone would
# lock the manager out. A manager at another address reaches no node until
# step 4 has run again on each of them (sudo haprion-node-prepare --manager <new>).
#
manager_sources() {
    local host="$1" addresses
    if [[ "$host" =~ ^[0-9]{1,3}(\.[0-9]{1,3}){3}$ ]]; then
        echo "$host"
        return 0
    fi
    addresses="$(getent ahostsv4 "$host" | awk '!seen[$1]++ { printf "%s%s", sep, $1; sep = "," }')" \
        || true
    [[ -n "$addresses" ]] \
        || die "cannot resolve MANAGER_HOST ${host} to an IPv4 address; the manager's keys are bound to it"
    echo "${host},${addresses}"
}

#
# One key's line in its account's authorized_keys, written as root, usable from
# SOURCES alone (manager_sources). A line for the same forced command is
# replaced, so a rotated key does not leave the old one able to ask.
#
write_key_line() {
    local user="$1" command="$2" key="$3" sources="$4"
    [[ "$key" =~ $PUBKEY_PATTERN ]] \
        || die "a key for ${command} must be one ssh-ed25519 public key (type and key, no comment)"
    [[ "$sources" =~ ^[A-Za-z0-9.,-]+$ ]] || die "the manager's addresses are not usable: ${sources}"
    local keys="${KEYS_HOME:-/home}/${user}/.ssh/authorized_keys"
    local forced="command=\"${command}\""
    local line="from=\"${sources}\",restrict,${forced} ${key}"
    if grep -qxF "$line" "$keys"; then
        log "  ok       ${command} in ${keys}"
        return
    fi
    local tmp
    tmp="$(mktemp)"
    grep -vF "$forced" "$keys" > "$tmp" || true
    printf '%s\n' "$line" >> "$tmp"
    install -m 644 "$tmp" "$keys"
    rm -f "$tmp"
    # Root's, as the whole home is (step 4, ensure_account); KEYS_HOME is for tests.
    [[ "$EUID" -ne 0 ]] || chown root:root "$keys"
    log "  written  ${command} in ${keys}"
}

#
# A purpose's line taken out of its account's authorized_keys, written as root:
# the join's document leaves out a key the manager does not have, and a line an
# earlier manager left for that purpose would otherwise still let it ask
# (review 26-10-24, 10-04).
#
remove_key_line() {
    local user="$1" command="$2"
    local keys="${KEYS_HOME:-/home}/${user}/.ssh/authorized_keys"
    local forced="command=\"${command}\""
    if [[ ! -f "$keys" ]] || ! grep -qF "$forced" "$keys"; then
        return 0
    fi
    local tmp
    tmp="$(mktemp)"
    grep -vF "$forced" "$keys" > "$tmp" || true
    install -m 644 "$tmp" "$keys"
    rm -f "$tmp"
    [[ "$EUID" -ne 0 ]] || chown root:root "$keys"
    log "  removed  ${command} from ${keys}  (the manager sent no key for it)"
}

#
# The key a purpose's line in its account's authorized_keys carries, or nothing.
#
existing_key_of() {
    local user="$1" command="$2"
    local keys="${KEYS_HOME:-/home}/${user}/.ssh/authorized_keys"
    [[ -f "$keys" ]] || return 0
    grep -F "command=\"${command}\"" "$keys" | grep -oE 'ssh-ed25519 [A-Za-z0-9+/]+=*' \
        | head -n 1 || true
}

#
# The manager's keys, one line per purpose (NODE_KEY_PURPOSES), each usable from
# MANAGER_SOURCES alone. A key in the answers is written. A join's document is
# the whole set, so a purpose it leaves out is taken away. Otherwise - step 4
# run again, by hand or by haprion-node-prepare - the line already there is
# bound again to the manager's addresses as they are now: a manager that moved
# reached no node, and running the step again changed nothing (review 26-10-25,
# 3-01).
#
write_manager_keys() {
    local purpose_line purpose account_var command key_var key
    for purpose_line in "${NODE_KEY_PURPOSES[@]}"; do
        read -r purpose _ account_var command <<<"$purpose_line"
        key_var="${purpose}_PUBKEY"
        key="${!key_var:-}"
        if [[ -z "$key" ]]; then
            if [[ "${JOINED_BY_MANAGER:-}" == yes ]]; then
                remove_key_line "${!account_var}" "$command"
                continue
            fi
            key="$(existing_key_of "${!account_var}" "$command")"
            [[ -n "$key" ]] || continue
        fi
        write_key_line "${!account_var}" "$command" "$key" "$MANAGER_SOURCES"
    done
}

#
# A key pair this node authenticates with, made here and never anywhere else:
# a private key a node uses has no reason to exist on the management host.
#
generate_pull_key() {
    local path="$1" comment="$2"
    if [[ -f "$path" ]]; then
        log "  ok       ${path}"
        return
    fi
    install -o root -g root -m 700 -d "$(dirname "$path")"
    rm -f "${path}.new" "${path}.new.pub"
    new_pull_key "$path" "$comment" || {
        rm -f "${path}.new" "${path}.new.pub"
        return 1
    }
    mv -f "${path}.new" "$path"
    mv -f "${path}.new.pub" "${path}.pub"
    log "  created  ${path}"
}

#
# Both fetch keys made new (haprion-node-key --new-keys), each beside the old
# one first: a key that cannot be made removes what was made and leaves both
# old pairs as they were. Only when both are made are they moved over the old
# ones, each file in one rename. Returns 1 when the old keys are as they were, 2 when
# a key file has been moved over (the caller says the fetch waits for the manager).
#
renew_pull_keys() {
    local config_path="$1" config_comment="$2" cert_path="$3" cert_comment="$4" path
    install -o root -g root -m 700 -d "$(dirname "$config_path")" "$(dirname "$cert_path")" \
        || return 1
    for path in "$config_path" "$cert_path"; do
        rm -f "${path}.new" "${path}.new.pub"
    done
    if ! new_pull_key "$config_path" "$config_comment" || ! new_pull_key "$cert_path" "$cert_comment"; then
        for path in "$config_path" "$cert_path"; do
            rm -f "${path}.new" "${path}.new.pub"
        done
        echo "  failed   a new fetch key could not be made; the old keys are as they were"
        return 1
    fi
    for path in "$config_path" "$cert_path"; do
        { mv -f "${path}.new" "$path" && mv -f "${path}.new.pub" "${path}.pub"; } || return 2
        log "  renewed  ${path}"
    done
}

#
# The one place a fetch key's form is decided: ed25519, no passphrase, root's, 600 and 644,
# made beside the key as `<path>.new` for the caller to move over it.
#
new_pull_key() {
    local path="$1" comment="$2"
    ssh-keygen -t ed25519 -N "" -C "$comment" -f "${path}.new" >/dev/null || return 1
    chown root:root "${path}.new" "${path}.new.pub" || return 1
    chmod 600 "${path}.new" && chmod 644 "${path}.new.pub"
}

#
# The public half of a fetch key, taken from the private one, which is what ssh signs
# with. A .pub that is not its pair (the two moves of a renewal stopped between them)
# is written again from the private key, so the file and the key cannot stay apart.
#
pull_public_half() {
    local path="$1" public stored comment problem
    if [[ ! -e "$path" ]]; then
        echo "  failed   ${path} does not exist" >&2
        return 1
    fi
    if [[ ! -f "$path" || ! -r "$path" ]]; then
        echo "  failed   ${path} is not a file this node can read" >&2
        return 1
    fi
    #
    # `-P ""` and no terminal: a key with a passphrase is refused here, with its own message, and
    # ssh-keygen never stops to ask. The node fetches unattended, so such a key cannot work.
    #
    problem="$(mktemp)" || return 1
    public="$(ssh-keygen -y -P "" -f "$path" </dev/null 2>"$problem" | cut -d' ' -f1,2)" || public=""
    if [[ -z "$public" ]]; then
        if grep -q 'passphrase' "$problem"; then
            echo "  failed   ${path} has a passphrase; this node fetches unattended and needs a key without one" >&2
        elif grep -q 'bad permissions' "$problem"; then
            echo "  failed   ${path} is readable by others; ssh ignores it until it is mode 600" >&2
        else
            echo "  failed   ${path} is not a private key ssh can read: $(tail -n 1 "$problem")" >&2
        fi
        rm -f "$problem"
        return 1
    fi
    rm -f "$problem"
    stored="$(cut -d' ' -f1,2 < "${path}.pub" 2>/dev/null || true)"
    if [[ "$stored" != "$public" ]]; then
        comment="$(cut -d' ' -f3- < "${path}.pub" 2>/dev/null || true)"
        printf '%s%s\n' "$public" "${comment:+ $comment}" > "${path}.pub.new" || return 1
        chmod 644 "${path}.pub.new" && mv -f "${path}.pub.new" "${path}.pub" || return 1
    fi
    echo "$public"
}

#
# node.conf as 04-node-prepare installs it, from the answers already loaded.
# Its own function so a node restore can be held to it: the restore derives an
# answers file from an archived node.conf, and a test renders that file back
# through exactly this template and expects the same bytes.
#
render_node_conf() {
    local cluster="$1" node_path="$2" logread_group="$3" node_conf
    node_conf="# Node configuration for Haprion. Rendered by install/04-node-prepare.
#
# Read by the node-side scripts in /usr/sbin. Root-owned and not writable
# by anyone else: it names the account and key used to fetch configuration, so
# whoever can edit it can redirect this node to another source.

CLUSTER=\"${cluster}\"
MANAGER=\"${MANAGER_HOST}\"${NODE_NAME:+
NODE_NAME=\"${NODE_NAME}\"}

# Where this node fetches its published configuration from.
CONFIG_PULL_USER=\"${PULL_USER}\"
CONFIG_PULL_KEY=\"${NODE_CONFIG_PULL_KEY}\"
CONFIG_REMOTE_PATH=\"${cluster}/current/${node_path}/\"

# Local accounts and groups a state backup captures. A rebuilt node with no way
# to log in is not a restored node, so operator accounts belong here too.
BACKUP_SERVICE_ACCOUNTS=\"${TRIGGER_USER} ${STATUS_USER} ${BACKUP_USER} ${LOGREAD_USER}\"
BACKUP_ACCOUNTS=\"${TRIGGER_USER} ${STATUS_USER} ${BACKUP_USER} ${LOGREAD_USER}${OPERATOR_ACCOUNTS:+ ${OPERATOR_ACCOUNTS}}\"
BACKUP_GROUPS=\"${logread_group}${EXTRA_BACKUP_GROUPS:+ ${EXTRA_BACKUP_GROUPS}}\"

# The operator's own files a state backup carries besides the product's -
# absolute paths, space-separated. A listed path that is missing fails the backup.
EXTRA_BACKUP_PATHS=\"${EXTRA_BACKUP_PATHS:-}\""
    if [[ -n "${NODE_CERT_PULL_KEY:-}" ]]; then
        node_conf+="

# Where this node fetches certificates from. A separate account and key: a node
# that may read configuration has no business reading certificates it was not
# asked for.
CERT_PULL_USER=\"${CERT_PULL_USER}\"
CERT_PULL_KEY=\"${NODE_CERT_PULL_KEY}\""
    fi
    printf '%s\n' "$node_conf"
}
