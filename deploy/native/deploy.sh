#!/usr/bin/env bash
# Deploy imcp2 to an existing Amazon Linux 2023 (arm64) host WITHOUT Docker on the
# box: ships the prebuilt binary, then runs the app and Caddy as
# native systemd services. Re-runnable (idempotent) — also use it to push updates.
#
# Prereqs:
#   - deploy/native/build.sh has produced build-out/imcp2
#   - SSH access to the host as a sudo-capable user
#   - DNS A/AAAA for $DOMAIN points at the host's public address(es)
#   - Security group allows inbound 80 + 443 from the internet (ACME + HTTPS)
#
# Usage:
#   HOST=ec2-user@1.2.3.4 DOMAIN=mcp.example.com ACME_EMAIL=you@example.com \
#     deploy/native/deploy.sh
set -euo pipefail

: "${HOST:?set HOST=user@host}"
: "${DOMAIN:?set DOMAIN=fqdn}"
: "${ACME_EMAIL:?set ACME_EMAIL=email}"
REMOTE_DIR="${REMOTE_DIR:-/opt/imcp2}"
SSH="ssh -o BatchMode=yes -o ConnectTimeout=20 $HOST"
# The connection that holds the host's deploy lock (below), with keep-alives.
LOCK_SSH="ssh -o BatchMode=yes -o ConnectTimeout=20 -o ServerAliveInterval=10 -o ServerAliveCountMax=3 $HOST"

here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
repo_root="$(cd "$here/../.." && pwd)"

[ -x "$repo_root/build-out/imcp2" ] || { echo "build-out/imcp2 missing — run deploy/native/build.sh first"; exit 1; }

# Refuse to ship a binary built for the wrong architecture. Without this the unit
# installs cleanly and then crash-loops on "Exec format error", which reads like an
# app bug rather than a build-target mistake. Read the ELF header directly — no
# dependency on `file` or its output wording.
bin="$repo_root/build-out/imcp2"
# Match all four magic bytes (0x7F 'E' 'L' 'F'), not just the "ELF" that trails
# them: a file whose first byte is anything else is not an ELF object however its
# next three read. A file shorter than four bytes leaves the tail fields empty and
# fails here too.
read -r magic0 magic1 magic2 magic3 <<<"$(od -An -tu1 -j0 -N4 "$bin")"
[ "$magic0 $magic1 $magic2 $magic3" = "127 69 76 70" ] || {
  echo "ERROR: $bin is not an ELF binary — did build.sh write something else there?" >&2
  exit 1
}
# e_machine is a 2-byte field at offset 18, in the byte order named by EI_DATA
# (offset 5: 1 = little-endian, 2 = big-endian). Read the whole field rather than
# assuming it fits in the low byte: it does for our targets (x86-64 is 0x003E,
# aarch64 0x00B7) but not in general — LoongArch is 258, whose low byte is 2.
elf_data="$(od -An -tu1 -j5 -N1 "$bin" | tr -d '[:space:]')"
read -r m0 m1 <<<"$(od -An -tu1 -j18 -N2 "$bin")"
case "$elf_data" in
  1) elf_machine=$(( m0 | (m1 << 8) )) ;;
  2) elf_machine=$(( (m0 << 8) | m1 )) ;;
  *) elf_machine=-1 ;;
esac
case "$elf_machine" in
  62)  built_for=x86_64 ;;   # 0x003E EM_X86_64
  183) built_for=aarch64 ;;  # 0x00B7 EM_AARCH64
  *)   built_for="unknown(e_machine=$elf_machine)" ;;
esac
host_arch="$($SSH 'uname -m')"
if [ "$built_for" != "$host_arch" ]; then
  echo "ERROR: build-out/imcp2 is $built_for but $HOST is $host_arch." >&2
  case "$host_arch" in
    x86_64)  echo "       Rebuild with: ARCH=amd64 deploy/native/build.sh" >&2 ;;
    aarch64) echo "       Rebuild with: ARCH=arm64 deploy/native/build.sh" >&2 ;;
  esac
  exit 1
fi
echo ">> architecture ok ($built_for -> $HOST)"

# Shared sessions (optional): IMCP2_SHARED_CANISTER_ID, from the GitHub
# Environment's variable of that name, points imcp2 at a session canister
# shared with other backends. It needs two root-only files on the host, which
# an operator provisions and nothing in this repository ever carries: the
# deployment keyring (/etc/imcp2/keys) and this node's canister identity
# (/etc/imcp2/identity.pem). Both are checked here, BEFORE anything is shipped,
# so a host that lacks them keeps running what it runs rather than restarting
# into a configuration it cannot serve. This first check sees only what stat
# shows; their contents are checked by the new binary itself once it is on
# the host, still before anything is installed (see "checking the
# shared-sessions configuration" below). Unset or empty: no sharing, and the
# drop-in is removed below.
shared_canister_id="${IMCP2_SHARED_CANISTER_ID:-}"
if [ -n "$shared_canister_id" ]; then
  # A 10-byte principal: five base32 groups, the last of three. Strict, since
  # the value is written into a unit file by a root shell.
  if [[ ! "$shared_canister_id" =~ ^[a-z2-7]{5}(-[a-z2-7]{5}){3}-[a-z2-7]{3}$ ]]; then
    echo "ERROR: IMCP2_SHARED_CANISTER_ID='$shared_canister_id' is not a canister id" >&2
    exit 1
  fi
  echo ">> shared sessions on (canister $shared_canister_id): checking the host's credentials"
  $SSH "sudo bash -s" <<'EOF'
set -e
bad=0
for f in /etc/imcp2/keys /etc/imcp2/identity.pem; do
  # No -L: a symlink is refused, not followed. uid:mode:type:size. GNU stat's
  # %F names a zero-length file "regular empty file": fold that into "regular
  # file" here, so an empty file reaches its own message below rather than
  # the owner/mode one.
  if ! meta="$(stat -c '%u:%a:%F:%s' "$f" 2>/dev/null)"; then
    echo "ERROR: $f does not exist" >&2
    bad=1
  elif kind="${meta%:*}" && [ "${kind/regular empty file/regular file}" != "0:600:regular file" ]; then
    echo "ERROR: $f must be a regular file owned by root with mode 600 (found uid:mode:type $kind)" >&2
    bad=1
  elif [ "${meta##*:}" = 0 ]; then
    echo "ERROR: $f is empty" >&2
    bad=1
  fi
done
if [ "$bad" -ne 0 ]; then
  cat >&2 <<'MSG'
Shared sessions are on (IMCP2_SHARED_CANISTER_ID is set) but this host lacks
their credentials. Provision them as root, then deploy again:
  install -d -m 700 -o root -g root /etc/imcp2
  install -m 600 -o root -g root <keyring file> /etc/imcp2/keys
  install -m 600 -o root -g root <this node's identity PEM> /etc/imcp2/identity.pem
(see deploy/native/README.md, "Shared sessions"), or unset the variable to
deploy without sharing. Nothing has been changed on the host.
MSG
  exit 1
fi
echo "credentials present: /etc/imcp2/keys, /etc/imcp2/identity.pem (root, 600)"
EOF
  # The drop-in imcp2.service gains. LoadCredential= hands each root-only file
  # to the service in its private credentials directory (%d), readable by the
  # service user alone, so the originals never need to be.
  shared_dropin="$(cat <<DROPIN
# Installed by imcp2 deploy/native/deploy.sh because the deployment sets
# IMCP2_SHARED_CANISTER_ID: imcp2 shares its OAuth / Internet Identity sessions
# with the other backends through that session canister. The keyring and this
# node's identity stay root-only in /etc/imcp2; systemd passes them to the
# service as credentials. A deploy without the variable removes this file.
[Service]
Environment=IMCP2_SHARED_CANISTER_ID=$shared_canister_id
LoadCredential=keys:/etc/imcp2/keys
LoadCredential=identity.pem:/etc/imcp2/identity.pem
Environment=IMCP2_SHARED_KEYS_FILE=%d/keys IMCP2_SHARED_IDENTITY_PEM_FILE=%d/identity.pem
DROPIN
)"
else
  shared_dropin=""
fi

echo ">> staging $REMOTE_DIR"
$SSH "sudo install -d -o \$(id -un) -g \$(id -gn) $REMOTE_DIR"

# What a run leaves behind if it stops: the binary it staged but did not
# install (removed), and the host's deploy lock (released).
staged=""
lock_pid=""
lock_dir=""
cleanup() {
  if [ -n "$staged" ]; then
    $SSH "rm -f $staged" || true
  fi
  if [ -n "$lock_pid" ]; then
    exec 9>&-
    for _ in 1 2 3 4 5 6 7 8 9 10; do
      kill -0 "$lock_pid" 2>/dev/null || break
      sleep 1
    done
    kill "$lock_pid" 2>/dev/null || true
  fi
  if [ -n "$lock_dir" ]; then
    rm -rf "$lock_dir"
  fi
}
trap cleanup EXIT

# One deploy at a time on this host, from staging the binary to the checks
# after the restart. Two that overlapped could interleave their steps, and
# leave one's binary running under the other's drop-in, which only the other's
# binary was checked against (a rollback from before sharing would then run
# unshared). The lock is flock's, on the host, held by a remote command that
# lives as long as this run keeps its stdin open: it is released when this run
# exits, however it exits, or when its connection drops. A deploy that finds
# it taken waits up to 15 minutes. The other steps run over connections of
# their own, so the run checks that the lock's connection still stands
# (need_lock) before each step that changes the host, and stops if it has
# dropped: another deploy may hold the lock by then. Keep-alives let a
# connection that dies silently be noticed within half a minute. Only
# installers that know of the lock take it: a deploy of a release from before
# it (a rollback through deploy-candidate.yml runs the release's own
# installer) does not, so keep manual deploys off the host while one runs.
# That workflow's own runs are serialized by its concurrency group.
lock_dir="$(mktemp -d)"
mkfifo "$lock_dir/stdin"
$LOCK_SSH "flock -w 900 $REMOTE_DIR/.deploy.lock sh -c 'echo held; exec cat >/dev/null'" \
  <"$lock_dir/stdin" >"$lock_dir/answer" &
lock_pid=$!
exec 9>"$lock_dir/stdin"
echo ">> taking the host's deploy lock ($REMOTE_DIR/.deploy.lock)"
until grep -qx held "$lock_dir/answer" 2>/dev/null; do
  if ! kill -0 "$lock_pid" 2>/dev/null; then
    echo "ERROR: could not take the deploy lock on $HOST within 15 minutes: another deploy holds it, or flock is missing there. Nothing has been changed." >&2
    exit 1
  fi
  sleep 1
done
need_lock() {
  if ! kill -0 "$lock_pid" 2>/dev/null; then
    echo "ERROR: the connection holding the host's deploy lock dropped before: $1. Another deploy may hold the lock now; deploy again once it is done. The host keeps what this run had done up to here." >&2
    exit 1
  fi
}

# Only the binary: every asset the server serves (landing page, favicon,
# privacy policy, support, terms, connect-error page, the skill:// bundle) is
# compiled into it with `include_str!`, so there is nothing to place beside it.
# It lands BESIDE the binary the service runs, as imcp2.new.<random>, and
# replaces it only once the checks below have passed: until then the host runs,
# and would restart into, exactly what it had. The name is this run's own
# (mktemp), so a deploy that overlaps this one cannot replace the file between
# this run's check and its install, and have it install a binary it never
# checked, or one still being written (the host's deploy lock above keeps runs
# apart as well). The file is removed if the run stops before installing it,
# and so is the fixed-name imcp2.new earlier deploys staged. Mode 755 whatever
# the login's umask: the check below runs this file as root, so no group may
# write it.
# Logged, so that whoever later runs this binary as root by hand can first check
# a root-owned copy against it (runbook 2.2): the file the service runs belongs
# to the service's user, which could replace it.
if command -v sha256sum >/dev/null; then
  shipped="$(sha256sum "$repo_root/build-out/imcp2" | cut -d' ' -f1)"
else
  shipped="$(shasum -a 256 "$repo_root/build-out/imcp2" | cut -d' ' -f1)"
fi
echo ">> shipping binary (sha256 $shipped)"
new_bin="$($SSH "rm -f $REMOTE_DIR/imcp2.new && mktemp $REMOTE_DIR/imcp2.new.XXXXXXXX")"
case "$new_bin" in
  "$REMOTE_DIR"/imcp2.new.*) ;;
  *) echo "ERROR: could not make a staging file in $REMOTE_DIR on $HOST (got '$new_bin')." >&2; exit 1 ;;
esac
staged="$new_bin"
need_lock "shipping the binary"
$SSH "cat > $new_bin && chmod 755 $new_bin" < "$repo_root/build-out/imcp2"
# Status dashboard (Node tool): shipped as source — it has no build step.
tar -C "$repo_root" -cf - monitoring | $SSH "tar -C $REMOTE_DIR -xf -"

if [ -n "$shared_canister_id" ]; then
  # The metadata check above cannot see inside the files: a keyring entry
  # truncated by a paste, or an encrypted or P-256 identity, passes it. imcp2
  # refuses either at start (exit 1), and Restart=always would turn that into a
  # restart every 3 s with every route behind Caddy answering 502. So the NEW
  # binary reads the very files the drop-in hands the service, with the same
  # variables, as root (they are root-only), while the old process still
  # serves: `shared-config-check` runs every check a start makes before it
  # binds, then stops, with no network call (design record §6.10). It prints
  # only public values (canister id, node principal, fingerprints) and its
  # errors never quote a key, so its output is safe in a public Actions log.
  # `env -i`: those variables and nothing else, as in the drop-in.
  #
  # Root runs a ROOT-OWNED copy, never the staged file itself: $REMOTE_DIR belongs
  # to the deploy user, which is also the UID the internet-facing imcp2.service
  # runs as, so a compromised service could swap the staged file between the upload
  # and this check and have root run its code with the keys readable (the same
  # boundary as the dashboard's root-owned copy below). Root takes the copy,
  # and its digest must be the shipped binary's, so whatever was swapped in
  # before the copy is refused rather than run. Each run takes a directory of
  # its own (root's, mode 700, from mktemp), so a deploy that overlaps this one
  # cannot put its copy where this one has checked the digest and is about to
  # run it.
  echo ">> checking the shared-sessions configuration with the new binary"
  check_dir="$($SSH "sudo mkdir -p /usr/local/libexec && sudo mktemp -d /usr/local/libexec/imcp2-check.XXXXXXXX")"
  case "$check_dir" in
    /usr/local/libexec/imcp2-check.*) ;;
    *) echo "ERROR: could not make a directory for the check on $HOST (got '$check_dir')." >&2; exit 1 ;;
  esac
  check_bin="$check_dir/imcp2"
  # A copy or digest that fails reads as no digest, which the check below
  # refuses with its message, rather than stopping the run here.
  copied="$($SSH "sudo install -m 700 -o root -g root $new_bin $check_bin && sudo sha256sum $check_bin" | cut -d' ' -f1)" ||
    copied=""
  if [ "$copied" != "$shipped" ]; then
    $SSH "sudo rm -rf $check_dir" || true
    staged="" # kept, as evidence
    echo "ERROR: $new_bin on $HOST (sha256 ${copied:-unreadable}) is not the binary this deploy shipped ($shipped). Nothing has been installed, and the file is left in place: find out what changed it before deploying again." >&2
    exit 1
  fi
  if ! $SSH "sudo env -i IMCP2_SHARED_CANISTER_ID=$shared_canister_id IMCP2_SHARED_KEYS_FILE=/etc/imcp2/keys IMCP2_SHARED_IDENTITY_PEM_FILE=/etc/imcp2/identity.pem $check_bin shared-config-check"; then
    cat >&2 <<MSG
ERROR: the new imcp2's shared-config-check failed on this host. Its Error: line
above names the variable it refuses; with no such line, the check could not run
at all. Nothing has been installed: imcp2 still runs, and would restart into,
the binary and drop-in it had. Fix the file as root
(docs/shared-sessions-operations.md, 4.1 and 4.2), check it with
  sudo env -i IMCP2_SHARED_CANISTER_ID=$shared_canister_id \\
    IMCP2_SHARED_KEYS_FILE=/etc/imcp2/keys \\
    IMCP2_SHARED_IDENTITY_PEM_FILE=/etc/imcp2/identity.pem \\
    $check_bin shared-config-check
(the root-owned copy of the new binary, in a directory this run made: remove
it with sudo rm -rf $check_dir once done), then deploy again, or unset the
variable to deploy without sharing.
MSG
    exit 1
  fi
  $SSH "sudo rm -rf $check_dir"
fi

# Every check of the new binary has passed (its architecture, and with sharing
# on the host's configuration): put it in place. A rename within one
# directory, so the unit never sees a half-written file, and the running
# process keeps its own (now unlinked) copy until the restart below.
echo ">> installing binary"
need_lock "installing the binary"
$SSH "mv -f $new_bin $REMOTE_DIR/imcp2"
staged=""

echo ">> rendering + installing units and Caddyfile, then (re)starting services"
# MCP_SERVE_BETA is set (to "1") only for the staging deployment, so /mcp-beta
# is exposed there and not in production; it defaults to empty (off) otherwise.
# OAUTH_CIMD_ENABLED comes from the GitHub Environment's variable of that name:
# Client ID Metadata Documents are on unless it is a falsey value (0/false/no/off);
# empty (unset) is on. A roll-out kill switch only, to be removed.
unit_mcp="$(sed -e "s#__PUBLIC_URL__#https://$DOMAIN#g" -e "s#__MCP_SERVE_BETA__#${MCP_SERVE_BETA:-}#g" -e "s#__OPENAI_APPS_CHALLENGE_TOKEN__#${OPENAI_APPS_CHALLENGE_TOKEN:-}#g" -e "s#__OAUTH_CIMD_ENABLED__#${OAUTH_CIMD_ENABLED:-}#g" "$here/imcp2.service")"
# SERVE_STATUS likewise is set (to "1") only for the staging deployment. Staging
# keeps the Caddyfile's marked /status/ block (minus the marker lines) so the
# dashboard is published at https://$DOMAIN/status/; production deletes the whole
# block, so its origin does not publish the dashboard -- the public status surface
# is status.internetcomputer.org. The imcp-status service is still installed and
# started on every host below: the Statuspage pusher that feeds that page runs
# inside it, and only the dashboard's exposure at /status/ is staging-only.
if [ -n "${SERVE_STATUS:-}" ]; then
  status_block=(-e '/__STATUS_BEGIN__/d' -e '/__STATUS_END__/d')
else
  status_block=(-e '/__STATUS_BEGIN__/,/__STATUS_END__/d')
fi
caddyfile="$(sed -e "s#__DOMAIN__#$DOMAIN#g" -e "s#__ACME_EMAIL__#$ACME_EMAIL#g" "${status_block[@]}" "$here/Caddyfile")"
caddy_unit="$(cat "$here/caddy.service")"
# The dashboard shows the monitored instances side by side. Every host renders
# the same set by default -- staging and production -- so the page reads the same
# wherever it is served. STATUS_TARGETS replaces the set (whitespace-separated
# name=origin entries, see monitoring/mcp-status/README.md), and STATUS_TARGET_II
# the II pins. The default pin belongs to the default set: production's II is
# pinned because that origin's edge answers /version with a redirect, so its
# pairing cannot be read from the server (drop the pin once the edge forwards
# /version) -- but a custom set gets no pin it did not ask for, since a pin for a
# target that is not in the list makes the dashboard refuse to start. `-` rather
# than `:-`, so an explicit empty STATUS_TARGET_II clears the default pin.
if [ "${STATUS_TARGETS+set}" = set ]; then
  status_targets="$STATUS_TARGETS"
  status_target_ii="${STATUS_TARGET_II-}"
else
  status_targets="staging=https://mcp.beta.id.ai production=https://mcp.internetcomputer.org"
  status_target_ii="${STATUS_TARGET_II-production=https://id.ai}"
fi
# The dashboard's SSRF allowlist: this host plus each target's host. Entries are
# matched as suffixes (like the built-in id.ai), so a listed host also admits its
# own subdomains -- the rule this deployment's own host has always been under.
# It used to be the PARENT domain (${DOMAIN#*.}) because the dashboard guessed
# the II origin by stripping the `mcp.` label -- on mcp.internetcomputer.org that
# silently allowlisted all of internetcomputer.org. The II origins now come from
# each server's /version (or a pin) and are covered by the built-in id.ai
# suffixes, so only the MCP hosts need adding.
status_allowed="$DOMAIN"
for entry in $status_targets; do
  h="${entry#*=}"; h="${h#*://}"; h="${h%%[/:]*}"
  case ",$status_allowed," in *",$h,"*) ;; *) status_allowed="$status_allowed,$h" ;; esac
done
unit_status="$(sed -e "s#__DOMAIN__#$DOMAIN#g" -e "s#__TARGETS__#$status_targets#g" -e "s#__TARGET_II__#$status_target_ii#g" -e "s#__ALLOWED_HOSTS__#$status_allowed#g" "$here/imcp-status.service")"

need_lock "installing the units and the drop-in, and restarting"
$SSH "sudo bash -s" <<EOF
set -e
# ca-certificates: rustls platform verifier reads the system trust store
command -v update-ca-trust >/dev/null && dnf install -y -q ca-certificates >/dev/null 2>&1 || true

# --- app service ---
cat > /etc/systemd/system/imcp2.service <<'UNIT'
$unit_mcp
UNIT

# --- shared sessions drop-in (rendered above; its files checked before
# shipping, and read by the new binary before it was installed) ---
# Root-only home of the shared-sessions credentials, created on every host so
# the documented provisioning step works on a fresh one. The daemon-reload
# below picks up the drop-in's arrival, change or removal.
install -d -m 700 -o root -g root /etc/imcp2
if [ -n "$shared_canister_id" ]; then
  install -d -m 755 /etc/systemd/system/imcp2.service.d
  cat > /etc/systemd/system/imcp2.service.d/shared.conf <<'UNIT'
$shared_dropin
UNIT
else
  rm -f /etc/systemd/system/imcp2.service.d/shared.conf
fi

# --- status dashboard service (Node) ---
# Install Node >= 20 if missing or too old (AL2023 provides the nodejs20 package).
node_major="\$(node -v 2>/dev/null | cut -c2- | cut -d. -f1)"
if [ -z "\$node_major" ] || [ "\$node_major" -lt 20 ] 2>/dev/null; then
  dnf install -y -q nodejs20 >/dev/null 2>&1 || dnf install -y -q nodejs >/dev/null 2>&1 || true
fi
# Dedicated UID for the dashboard: it can carry a Statuspage API key in its
# environment, so it must not share a user with the internet-facing imcp2
# service (same-UID processes can read each other's /proc/<pid>/environ).
id imcp-status >/dev/null 2>&1 || useradd --system --no-create-home --shell /sbin/nologin imcp-status
# Root-only directory for the optional Statuspage credentials
# (/etc/imcp-status/statuspage.env, mode 600 — see the mcp-status README).
# Provisioned here so the documented setup step works on a fresh host; systemd
# reads the EnvironmentFile as root, so no other user needs access.
install -d -m 700 -o root -g root /etc/imcp-status
# Execute a ROOT-OWNED copy of the dashboard source, not the staged copy under
# $REMOTE_DIR: the staging tree is owned (and writable) by the deploy/SSH user,
# which is also the UID the internet-facing imcp2.service runs as — a
# compromised main service could edit server.js there and have the next
# dashboard restart run its code in the secret-bearing service. Refresh the
# copy on every deploy; strip group/other write (files stay world-readable, so
# the unprivileged imcp-status user can run them).
rm -rf /opt/imcp-status
cp -a $REMOTE_DIR/monitoring/mcp-status /opt/imcp-status
chown -R root:root /opt/imcp-status
chmod -R go-w /opt/imcp-status
cat > /etc/systemd/system/imcp-status.service <<'UNIT'
$unit_status
UNIT

# --- caddy: install static binary if missing, create user/dirs ---
if [ ! -x /usr/local/bin/caddy ]; then
  # Match the host, not the build host: this box may be Graviton or x86_64.
  case "\$(uname -m)" in
    aarch64) caddy_arch=arm64 ;;
    x86_64)  caddy_arch=amd64 ;;
    *) echo "unsupported architecture \$(uname -m) for caddy download" >&2; exit 1 ;;
  esac
  curl -fsSL "https://caddyserver.com/api/download?os=linux&arch=\$caddy_arch" -o /usr/local/bin/caddy
  chmod +x /usr/local/bin/caddy
fi
id caddy >/dev/null 2>&1 || useradd --system --home-dir /var/lib/caddy --shell /sbin/nologin caddy
mkdir -p /etc/caddy /var/lib/caddy && chown -R caddy:caddy /var/lib/caddy

cat > /etc/caddy/Caddyfile <<'CADDY'
$caddyfile
CADDY

cat > /etc/systemd/system/caddy.service <<'UNIT'
$caddy_unit
UNIT

# --- log retention: bound journald to the privacy policy's three months ---
# Everything this deployment logs (imcp2 tracing, Caddy, the dashboard) lands
# in journald, whose default retention is size-based with no time cap — logs
# could outlive the "retained for up to three months" the ICP MCP privacy
# policy states. MaxRetentionSec deletes an archived journal FILE once its
# newest entry passes the cap, so a file's oldest entries can overshoot by one
# rotation period; MaxFileSec=1week bounds that overshoot, making the worst
# case 12+1 weeks (~91 days). Size-based vacuuming may still delete entries
# sooner, which the policy's "up to" wording allows. A drop-in (not an edit to
# journald.conf) so the setting is owned by this deploy and idempotent.
mkdir -p /etc/systemd/journald.conf.d
cat > /etc/systemd/journald.conf.d/90-imcp2-retention.conf <<'JOURNALD'
# Installed by imcp2 deploy/native/deploy.sh. Bounds log retention to match
# the ICP MCP privacy policy ("technical logs are retained for up to three
# months"): files rotate at most weekly and are deleted 12 weeks after their
# newest entry. Size pressure may delete them sooner.
[Journal]
MaxFileSec=1week
MaxRetentionSec=12week
JOURNALD
systemctl restart systemd-journald

# One-time migration off the pre-rename unit: imcp2.service replaces
# mcp-poc.service. Stop, disable, and remove the old unit (if present) so the
# two don't contend for :8000 on hosts first deployed before the rename.
if systemctl cat mcp-poc.service >/dev/null 2>&1; then
  systemctl disable --now mcp-poc.service || true
  rm -f /etc/systemd/system/mcp-poc.service
fi

systemctl daemon-reload
systemctl enable imcp2 caddy
systemctl restart imcp2
systemctl restart caddy
if command -v node >/dev/null 2>&1; then
  systemctl enable imcp-status
  systemctl restart imcp-status
else
  echo "WARNING: node not installed; imcp-status dashboard not started" >&2
fi
EOF

echo ">> deployed. Verifying..."
sleep 6
$SSH "systemctl is-active imcp2 caddy imcp-status; ss -tlnp 2>/dev/null | grep -E ':(80|443|8000|8137)\b' || true"

# The drop-in is what turns sharing on or off, so confirm systemd runs imcp2
# with exactly the state this deploy asked for. Read whole, then matched: piped
# into grep -q under pipefail, ssh could die of the closed pipe after a match
# and turn it into a miss.
drop_ins="$($SSH "systemctl show imcp2 -p DropInPaths --value")"
if grep -q 'imcp2\.service\.d/shared\.conf' <<<"$drop_ins"; then
  shared_loaded=1
else
  shared_loaded=""
fi
if [ -n "$shared_canister_id" ] && [ -z "$shared_loaded" ]; then
  echo "FATAL: shared sessions were requested, but imcp2 runs without imcp2.service.d/shared.conf" >&2
  exit 1
elif [ -z "$shared_canister_id" ] && [ -n "$shared_loaded" ]; then
  echo "FATAL: shared sessions were not requested, but imcp2 still runs with imcp2.service.d/shared.conf" >&2
  exit 1
fi
if [ -n "$shared_canister_id" ]; then
  # Reported, not enforced: readiness also needs what no deploy controls (this
  # node's identity on the canister's allow-list, the key check published, a
  # first sync), and a node that is not ready answers 503 on the MCP routes
  # rather than misbehaving.
  ready=""
  for attempt in 1 2 3 4 5 6 7 8 9 10; do
    code="$($SSH "curl -s --max-time 5 -o /dev/null -w '%{http_code}' http://127.0.0.1:8000/ready/shared" || true)"
    if [ "$code" = 200 ]; then
      ready=1
      echo "shared sessions: /ready/shared -> 200 (attempt $attempt)"
      break
    fi
    sleep 3
  done
  if [ -z "$ready" ]; then
    echo "WARNING: shared sessions are on but /ready/shared answered ${code:-nothing} after 30 s: see 'journalctl -u imcp2' and the runbook (docs/shared-sessions-operations.md: allow-list, key check)" >&2
  fi
else
  echo "shared sessions: off (no IMCP2_SHARED_CANISTER_ID)"
fi

# The unit hardcodes MCP_SERVE_METRICS=1, so a missing /metrics means the
# environment did not take effect or the app is not up — fatal, or the scrape
# target silently returns nothing. This proves the app serves the endpoint; it
# does NOT prove a scraper can reach it (security-group ingress on TCP 8000
# cannot be probed from a GitHub-hosted runner, which is not on the VPN).
metrics_ok=""
for attempt in 1 2 3 4 5; do
  if $SSH "curl -fsS --max-time 5 http://127.0.0.1:8000/metrics | grep -q imcp2_build_info"; then
    metrics_ok=1
    echo "on-host loopback /metrics -> serving the exposition (attempt $attempt)"
    break
  fi
  sleep 3
done
if [ -z "$metrics_ok" ]; then
  echo "FATAL: on-host /metrics never served imcp2_build_info; MCP_SERVE_METRICS did not take effect, or the app is not up" >&2
  exit 1
fi

# The host reaching itself on its private address proves the app bound 0.0.0.0
# and no host-local firewall drops :8000. The address is never printed — this
# repo's Actions logs are public, and curl's errors would carry the URL, so its
# stderr is dropped. A warning, not fatal: only scraping is affected, and the
# remedy is a firewall change a failed deploy would not bring closer.
if $SSH 'addr="$(hostname -I 2>/dev/null | awk "{print \$1}")"; [ -n "$addr" ] && curl -fsS --max-time 5 "http://$addr:8000/metrics" 2>/dev/null | grep -q imcp2_build_info'; then
  echo "on-host private-address /metrics -> reachable off loopback (scraper ingress still unverified)"
else
  echo "WARNING: /metrics did not answer on the host's private address; a scraper cannot reach it (app bound to loopback, or a host firewall drops :8000)" >&2
fi

echo ">> external check:"
# --max-time on every external request: an origin that accepts the connection but
# never finishes the response would otherwise hang the deploy (`|| true` handles a
# non-zero exit, not the absence of one).
curl -sS --max-time 20 -o /dev/null -w "https://$DOMAIN/ -> HTTP %{http_code} (TLS verify %{ssl_verify_result})\n" "https://$DOMAIN/" || true
curl -sS --max-time 20 -o /dev/null -w "https://$DOMAIN/status/ -> HTTP %{http_code}\n" "https://$DOMAIN/status/" || true

# /metrics must NOT be reachable on the public origin: the Caddyfile answers it
# with a 404, and losing that one block would publish the exposition. Ask Caddy
# itself, from the host, with $DOMAIN pinned to loopback so its site block
# answers: production's public name now resolves to a fronting edge that
# redirects every non-MCP path, so the public answer says nothing about this
# host. -k because the question is the route, not the certificate.
hidden=""
for attempt in 1 2 3 4 5; do
  code="$($SSH "curl -ksS --max-time 10 -o /dev/null -w '%{http_code}' --resolve '$DOMAIN:443:127.0.0.1' 'https://$DOMAIN/metrics'" || echo 000)"
  if [ "$code" = 404 ]; then
    hidden=1
    echo "caddy on the host: https://$DOMAIN/metrics -> HTTP 404 (not published, as intended)"
    break
  fi
  echo "caddy on the host: https://$DOMAIN/metrics -> HTTP $code, expected 404 (attempt $attempt)" >&2
  sleep 3
done
if [ -z "$hidden" ]; then
  echo "FATAL: Caddy never answered the configured 404 for /metrics, so its exposure is unproven" >&2
  exit 1
fi

# Through the public name too, redirects followed: the exposition's own marker
# in the body is what proves it public, whatever sits in front. A status alone
# proves nothing either way (an edge's 200 page, a redirect elsewhere).
public="$(mktemp)"
summary="$(curl -sSL --max-redirs 5 --max-time 20 -o "$public" -w '%{http_code} at %{url_effective}' "https://$DOMAIN/metrics")" || summary="${summary:-000} (request failed)"
if grep -q imcp2_build_info "$public"; then
  echo "FATAL: https://$DOMAIN/metrics serves the Prometheus exposition publicly ($summary)" >&2
  exit 1
fi
rm -f "$public"
echo "https://$DOMAIN/metrics -> $summary; no exposition in the body"
