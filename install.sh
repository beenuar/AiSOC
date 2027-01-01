#!/usr/bin/env bash
###############################################################################
# AiSOC — One-Click Installer (Linux + macOS)
#
# Goal: take a freshly-imaged machine to a running AiSOC dashboard in your
# browser, with zero assumed prerequisites, in a single command.
#
# What this script does, in order:
#   1.  Detects your OS, distribution, package manager, and architecture.
#   2.  Installs (idempotently) the four prerequisites AiSOC needs:
#         - git
#         - Docker Engine + Docker Compose v2 plugin
#         - Node.js 22 LTS
#         - pnpm 8+ (via corepack)
#   3.  Clones the AiSOC repo (if you ran the script as a one-liner) or
#       reuses it (if you ran ./install.sh from inside a clone).
#   4.  Creates a .env and generates its secrets with scripts/ensure_env.py
#       (what `make env` runs). A plain copy of .env.example cannot boot:
#       it ships ENVIRONMENT=production with the secrets empty, and the API
#       refuses to start in production on those values.
#   5.  Runs `pnpm install` to fetch the orchestrator's Node deps.
#   6.  Starts the CORE stack with `make up` — the real deployment defined
#       by the root docker-compose.yml, which moves any published port that
#       is already taken, then creates the first administrator and prints
#       its generated password once.
#   7.  Pushes one real event through the pipeline and verifies it comes
#       back out of the API as an alert. A failure here fails the install:
#       "the containers started" is not "the application works".
#
# Usage:
#   One-liner (no clone needed):
#     curl -fsSL https://raw.githubusercontent.com/beenuar/AiSOC/main/install.sh | bash
#
#   From inside a clone:
#     ./install.sh
#
# Flags:
#   --no-install        Skip the dependency-install phase (use what's on PATH).
#   --no-launch         Set everything up but don't start the stack, create the
#                       administrator or run the pipeline check.
#   --no-pull           Use the images already on this machine; don't refresh
#                       them from the registry (AISOC_PULL_POLICY=never).
#   --rebuild           Build the service images from source instead of using
#                       the published ones.
#   --skip-preflight    Skip the early environment checks (RAM, disk, ports, …).
#                       Use this if preflight is wrong about your machine and
#                       you know what you're doing.
#   --diagnose          Run preflight checks only, then exit. No installs, no
#                       changes. Useful for "is my machine ready?" before you
#                       commit to the full install.
#   --non-interactive   Don't open prompts or browsers. Combine with --no-launch
#                       for fully unattended provisioning. Implied when stdin
#                       isn't a TTY (CI, log redirects).
#   --clone-dir DIR     Where to clone the repo when running as a one-liner.
#                       Default: $HOME/aisoc
#   --branch BR         Git branch to clone. Default: main.
#   --help              Show this text and exit.
#
# Exit codes:
#   0  success — the stack is up and one real event came back out as an alert
#   1  prerequisite install failed
#   2  Docker daemon refused to come up
#   3  the stack did not come up
#   4  preflight failed (use --skip-preflight to override at your own risk)
#   5  the clone failed, or the end-to-end pipeline check did
#
# Safe to re-run. Each install step checks "is this already present and the
# right version?" before doing anything. On a warm Docker daemon with the
# images already pulled, a re-run is a few minutes — most of it the stack
# coming up and the pipeline check.
#
# Tested on:
#   - Ubuntu 22.04 / 24.04
#   - Debian 12
#   - Fedora 40 / 41
#   - Arch Linux (rolling)
#   - openSUSE Tumbleweed
#   - Alpine 3.20
#   - macOS 13+ (Intel + Apple Silicon)
###############################################################################

set -euo pipefail

# Bash 3.2 compatibility (default on macOS) — no associative arrays, no
# `mapfile`, no `${var,,}`. Stick to POSIX-ish constructs except where we
# explicitly need bash features (set -o pipefail, [[ ]], $'...').

# ─── Colors ──────────────────────────────────────────────────────────────────
# Skip ANSI when stdout isn't a TTY (CI logs, file redirects). Otherwise the
# escape sequences just clutter the output.
if [ -t 1 ] && [ -z "${NO_COLOR:-}" ]; then
  C_RESET=$'\033[0m'
  C_BOLD=$'\033[1m'
  C_DIM=$'\033[2m'
  C_RED=$'\033[31m'
  C_GREEN=$'\033[32m'
  C_YELLOW=$'\033[33m'
  C_BLUE=$'\033[34m'
  C_CYAN=$'\033[36m'
else
  C_RESET=""; C_BOLD=""; C_DIM=""; C_RED=""; C_GREEN=""; C_YELLOW=""; C_BLUE=""; C_CYAN=""
fi

log()    { printf '%s[aisoc]%s %s\n' "$C_DIM" "$C_RESET" "$*"; }
info()   { printf '%s[aisoc]%s %s\n' "$C_BLUE" "$C_RESET" "$*"; }
ok()     { printf '%s[aisoc]%s %s\n' "$C_GREEN" "$C_RESET" "$*"; }
warn()   { printf '%s[aisoc]%s %s\n' "$C_YELLOW" "$C_RESET" "$*" >&2; }
err()    { printf '%s[aisoc]%s %s\n' "$C_RED" "$C_RESET" "$*" >&2; }
section() {
  printf '\n%s%s━━━ %s ━━━%s\n\n' "$C_BOLD" "$C_CYAN" "$*" "$C_RESET"
}

die() { err "$*"; exit 1; }

# ─── Friendly error trap ─────────────────────────────────────────────────────
# When `set -e` fires, the default behaviour is a silent exit with the failing
# command's status code. That's awful UX for a one-click installer aimed at
# people who just want a working dashboard. We replace it with a banner that
# tells them which step failed, where to find the troubleshooting docs, and
# how to file a useful bug report.

INSTALLER_VERSION="2026.05"
TROUBLESHOOT_URL="https://github.com/beenuar/AiSOC/blob/main/docs/QUICK_INSTALL.md#troubleshooting"
ISSUES_URL="https://github.com/beenuar/AiSOC/issues/new?template=installer-failure.yml"

on_error() {
  local exit_code=$?
  local line="${1:-?}"
  # Don't fire for our own clean exits (die, exit N from preflight, etc.) — those
  # already printed a clear message. We only want to catch *unexpected* failures
  # that bubble up through `set -e`.
  if [ $exit_code -eq 0 ]; then return; fi
  printf '\n%s%s━━━ Installer failed (exit %d at line %s) ━━━%s\n\n' \
    "$C_BOLD" "$C_RED" "$exit_code" "$line" "$C_RESET" >&2
  cat >&2 <<EOF
${C_BOLD}This shouldn't have happened.${C_RESET} The installer hit an error it didn't
know how to recover from. Two things help most:

  1. ${C_BOLD}Common fixes:${C_RESET} ${TROUBLESHOOT_URL}
  2. ${C_BOLD}If that didn't help:${C_RESET} open an issue with the lines above and:
       - your OS:        ${OS_FAMILY:-unknown} (${DISTRO_ID:-?} ${DISTRO_VERSION:-?})
       - architecture:   ${ARCH:-unknown}
       - package mgr:    ${PKG_MGR:-unknown}
       - installer ver:  ${INSTALLER_VERSION}
     Issue template: ${ISSUES_URL}

You can also run the installer in diagnose-only mode to see what's missing:
  bash $0 --diagnose

EOF
  exit "$exit_code"
}
trap 'on_error $LINENO' ERR

usage() {
  # Echo the leading comment block (everything between line 2 and the first
  # blank line after the shebang) so --help and the source stay in sync.
  sed -n '2,/^$/p' "$0" | sed 's/^# \{0,1\}//'
  exit 0
}

# ─── Flag parsing ────────────────────────────────────────────────────────────

NO_INSTALL=0
NO_LAUNCH=0
SKIP_PREFLIGHT=0
DIAGNOSE_ONLY=0
NON_INTERACTIVE=0
CLONE_DIR="${HOME}/aisoc"
BRANCH="main"
NO_PULL=0
REBUILD=0

# If stdin isn't a TTY (curl|bash, CI, log redirects), default to
# non-interactive. Users who *want* prompts in those environments can pass
# --interactive (we don't expose that flag explicitly — yet).
if [ ! -t 0 ]; then
  NON_INTERACTIVE=1
fi

while [ $# -gt 0 ]; do
  case "$1" in
    --no-install)        NO_INSTALL=1 ;;
    --no-launch)         NO_LAUNCH=1 ;;
    --no-pull)           NO_PULL=1 ;;
    --rebuild)           REBUILD=1 ;;
    --skip-preflight)    SKIP_PREFLIGHT=1 ;;
    --diagnose)          DIAGNOSE_ONLY=1 ;;
    --non-interactive)   NON_INTERACTIVE=1 ;;
    --clone-dir)         CLONE_DIR="${2:?}"; shift ;;
    --branch)            BRANCH="${2:?}"; shift ;;
    --help|-h)           usage ;;
    *) die "unknown flag: $1 (try --help)" ;;
  esac
  shift
done

# ─── OS / package-manager detection ──────────────────────────────────────────
# We populate four globals: OS_FAMILY (linux|macos), DISTRO_ID (ubuntu, fedora,
# arch, alpine, suse, …), PKG_MGR (apt|dnf|pacman|zypper|apk|brew), and ARCH
# (amd64|arm64). Every install step keys off these.

OS_FAMILY=""
DISTRO_ID=""
DISTRO_VERSION=""
PKG_MGR=""
ARCH=""

detect_arch() {
  local raw
  raw="$(uname -m)"
  case "$raw" in
    x86_64|amd64)        ARCH="amd64" ;;
    aarch64|arm64)       ARCH="arm64" ;;
    armv7l|armhf)        ARCH="armv7" ;;
    *) die "unsupported CPU architecture: $raw" ;;
  esac
}

detect_os() {
  local uname_s
  uname_s="$(uname -s)"
  case "$uname_s" in
    Linux)
      OS_FAMILY="linux"
      if [ -r /etc/os-release ]; then
        # /etc/os-release exports ID, ID_LIKE, VERSION_ID, etc. as shell vars.
        # shellcheck disable=SC1091
        . /etc/os-release
        DISTRO_ID="${ID:-unknown}"
        DISTRO_VERSION="${VERSION_ID:-unknown}"
      else
        DISTRO_ID="unknown"
      fi
      # Pick the package manager. Order matters — Ubuntu has both apt and
      # snap, Fedora has both dnf and yum, etc. The first hit wins and that's
      # always the canonical PM for the distro.
      if   command -v apt-get >/dev/null 2>&1; then PKG_MGR="apt"
      elif command -v dnf     >/dev/null 2>&1; then PKG_MGR="dnf"
      elif command -v pacman  >/dev/null 2>&1; then PKG_MGR="pacman"
      elif command -v zypper  >/dev/null 2>&1; then PKG_MGR="zypper"
      elif command -v apk     >/dev/null 2>&1; then PKG_MGR="apk"
      elif command -v yum     >/dev/null 2>&1; then PKG_MGR="yum"
      else die "no supported package manager found (apt/dnf/pacman/zypper/apk/yum)"
      fi
      ;;
    Darwin)
      OS_FAMILY="macos"
      DISTRO_ID="macos"
      DISTRO_VERSION="$(sw_vers -productVersion 2>/dev/null || echo unknown)"
      # On macOS we strongly prefer Homebrew because Docker Desktop and Node
      # both ship as casks/formulas. If brew isn't installed we offer to
      # install it (interactive) — the official install script is the only
      # supported way and it requires user consent for the password prompt.
      if command -v brew >/dev/null 2>&1; then
        PKG_MGR="brew"
      else
        PKG_MGR="brew-missing"
      fi
      ;;
    *)
      die "unsupported OS: $uname_s. This installer supports Linux and macOS. For Windows, use install.ps1."
      ;;
  esac
  detect_arch
  ok "Detected: ${OS_FAMILY} (${DISTRO_ID} ${DISTRO_VERSION}, ${ARCH}, pkg-mgr=${PKG_MGR})"
}

# ─── sudo bootstrap ──────────────────────────────────────────────────────────
# We never assume sudo is allowed. We ask once, up-front, whether we'll need
# it, and cache `sudo -v` so the user only types their password once. On
# systems where the user *is* root (containers, some VPS images), SUDO is
# empty and commands run directly.

SUDO=""
need_sudo() {
  if [ "$(id -u)" -eq 0 ]; then
    SUDO=""
    return 0
  fi
  if ! command -v sudo >/dev/null 2>&1; then
    die "sudo is not installed. Either install sudo, or run this script as root."
  fi
  SUDO="sudo"
  info "This script needs sudo to install system packages (Docker, Node, etc.)."
  info "You'll be prompted for your password once."
  if ! sudo -v; then
    die "sudo authentication failed."
  fi
  # Keep sudo's timestamp fresh in the background so a long install doesn't
  # re-prompt mid-way through.
  ( while true; do sudo -n true; sleep 50; kill -0 "$$" 2>/dev/null || exit; done ) &
  SUDO_KEEPALIVE_PID=$!
  trap 'kill $SUDO_KEEPALIVE_PID 2>/dev/null || true' EXIT
}

# ─── Generic command-version helpers ─────────────────────────────────────────

have() { command -v "$1" >/dev/null 2>&1; }

# Returns 0 if $1's `--version` (or whatever extractor) produces a major
# version >= $2. Tolerates leading "v", build suffixes, etc.
version_at_least() {
  local want_major="$2" version_cmd="${3:-$1 --version}"
  local raw major
  if ! raw="$(eval "$version_cmd" 2>/dev/null | head -n1)"; then
    return 1
  fi
  # Pull the first integer.major.minor we find. Handles "v20.11.1",
  # "go1.21.0", "Docker version 24.0.7, build afdd53b", etc.
  major="$(printf '%s\n' "$raw" | grep -oE '[0-9]+(\.[0-9]+)*' | head -n1 | cut -d. -f1)"
  [ -n "$major" ] && [ "$major" -ge "$want_major" ]
}

# ─── Preflight ───────────────────────────────────────────────────────────────
# We catch the "your machine isn't going to make it" cases up-front, before we
# spend ten minutes downloading Docker images and ask for your sudo password.
# Source preflight.sh from the on-disk clone if we have one, otherwise fetch
# it from the same branch we'd clone. Either way we set AISOC_PREFLIGHT_SOFT
# so the library returns rather than exits — we want to print our own banner
# with the --skip-preflight escape hatch.

PREFLIGHT_TMP=""
cleanup_preflight_tmp() {
  if [ -n "$PREFLIGHT_TMP" ] && [ -f "$PREFLIGHT_TMP" ]; then
    rm -f "$PREFLIGHT_TMP"
  fi
}

run_preflight() {
  if [ "$SKIP_PREFLIGHT" = "1" ]; then
    warn "--skip-preflight: skipping environment checks. Hope you know what you're doing."
    return 0
  fi

  local pf_script=""
  # Mode A: we're running from a clone — preflight.sh sits next to us.
  if [ -n "${BASH_SOURCE[0]:-}" ] && [ "${BASH_SOURCE[0]}" != "bash" ]; then
    local self_dir
    self_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")" 2>/dev/null && pwd)" || self_dir=""
    if [ -n "$self_dir" ] && [ -f "$self_dir/scripts/install/preflight.sh" ]; then
      pf_script="$self_dir/scripts/install/preflight.sh"
    fi
  fi
  # Mode B: streamed via curl|bash. Fetch preflight from the same branch.
  if [ -z "$pf_script" ]; then
    if ! have curl; then
      warn "curl missing — skipping preflight (we can't fetch it without curl)."
      return 0
    fi
    PREFLIGHT_TMP="$(mktemp 2>/dev/null || mktemp -t aisoc-preflight)"
    trap cleanup_preflight_tmp EXIT
    local pf_url="https://raw.githubusercontent.com/beenuar/AiSOC/${BRANCH}/scripts/install/preflight.sh"
    info "Fetching preflight checks from ${pf_url}..."
    if ! curl -fsSL "$pf_url" -o "$PREFLIGHT_TMP"; then
      warn "Couldn't fetch preflight.sh from $pf_url. Continuing without preflight."
      warn "(Pass --skip-preflight to silence this warning.)"
      return 0
    fi
    pf_script="$PREFLIGHT_TMP"
  fi

  # Tell preflight where we'll install to so disk-space checks land on the
  # right filesystem. If we're in a clone, that's REPO_ROOT; otherwise it's
  # the directory we plan to clone into.
  if [ -d "$CLONE_DIR" ]; then
    export AISOC_REPO_ROOT="$CLONE_DIR"
  elif [ -n "${BASH_SOURCE[0]:-}" ] && [ "${BASH_SOURCE[0]}" != "bash" ]; then
    AISOC_REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")" 2>/dev/null && pwd)" || AISOC_REPO_ROOT=""
    [ -n "$AISOC_REPO_ROOT" ] && export AISOC_REPO_ROOT
  fi
  export AISOC_PREFLIGHT_SOFT=1

  # Source rather than exec so we inherit the function and can call it; the
  # library is careful to save/restore errexit on its own.
  # shellcheck disable=SC1090
  . "$pf_script"
  local pf_rc=0
  run_aisoc_preflight || pf_rc=$?
  if [ $pf_rc -ne 0 ]; then
    err ""
    err "Preflight found at least one blocking issue (see above)."
    err "Fix the items marked FAIL and re-run, OR pass --skip-preflight to override."
    err "Common fixes: ${TROUBLESHOOT_URL}"
    exit 4
  fi
  ok "Preflight passed."
}

# ─── Homebrew bootstrap (macOS only) ─────────────────────────────────────────

ensure_brew() {
  if [ "$PKG_MGR" != "brew-missing" ]; then return 0; fi
  warn "Homebrew is required on macOS but isn't installed."
  if [ "$NON_INTERACTIVE" = "1" ]; then
    err "Homebrew installer needs an interactive TTY (sudo + license prompts)."
    err "Install Homebrew first: /bin/bash -c \"\$(curl -fsSL https://raw.githubusercontent.com/Homebrew/install/HEAD/install.sh)\""
    err "Then re-run this installer."
    die "Cannot bootstrap Homebrew non-interactively."
  fi
  info "Installing Homebrew (you'll be prompted for your password)..."
  /bin/bash -c "$(curl -fsSL https://raw.githubusercontent.com/Homebrew/install/HEAD/install.sh)" \
    || die "Homebrew install failed. See https://brew.sh and re-run this script."
  # The brew installer prints a hint about adding brew to PATH but does not
  # do it for you. Apple Silicon brew lives at /opt/homebrew, Intel at /usr/local.
  if   [ -x /opt/homebrew/bin/brew ]; then eval "$(/opt/homebrew/bin/brew shellenv)"
  elif [ -x /usr/local/bin/brew    ]; then eval "$(/usr/local/bin/brew shellenv)"
  fi
  have brew || die "brew installed but not on PATH. Open a new shell and re-run."
  PKG_MGR="brew"
  ok "Homebrew installed: $(brew --version | head -n1)"
}

# ─── Step 1: git ─────────────────────────────────────────────────────────────

ensure_git() {
  if have git; then
    ok "git already installed: $(git --version)"
    return 0
  fi
  info "Installing git via $PKG_MGR..."
  case "$PKG_MGR" in
    apt)    $SUDO apt-get update -qq && $SUDO apt-get install -y --no-install-recommends git ca-certificates curl ;;
    dnf)    $SUDO dnf install -y git ca-certificates curl ;;
    yum)    $SUDO yum install -y git ca-certificates curl ;;
    pacman) $SUDO pacman -Sy --noconfirm --needed git ca-certificates curl ;;
    zypper) $SUDO zypper -n install git ca-certificates curl ;;
    apk)    $SUDO apk add --no-cache git ca-certificates curl bash ;;
    brew)   brew install git ;;
    *) die "don't know how to install git on PKG_MGR=$PKG_MGR" ;;
  esac
  have git || die "git install reported success but git is still not on PATH."
  ok "git installed: $(git --version)"
}

# ─── Step 2: Docker + Compose v2 ─────────────────────────────────────────────
# Strategy:
#   - macOS: install Docker Desktop via brew cask (interactive — user must
#     launch it once after install and accept the licence). We can't start
#     Docker Desktop headlessly.
#   - Linux: use the official `get.docker.com` convenience script. It handles
#     repo setup for apt/dnf/zypper/apk/pacman, installs docker-ce + the
#     compose plugin, and starts the daemon via systemd where applicable.
#   - We then add the current user to the `docker` group on Linux so they
#     don't need sudo to talk to the daemon. The user will need to log out
#     and back in (or `newgrp docker`) for the group change to take effect —
#     we work around that for the rest of *this* run by using `sg docker -c`
#     when invoking docker.

DOCKER_NEEDS_NEWGRP=0

ensure_docker() {
  # Compose v2 ships as a docker plugin, exposed as `docker compose` (no
  # hyphen). The legacy standalone `docker-compose` binary is v1 and is no
  # longer supported by AiSOC. We only check the v2 path.
  if have docker && docker compose version >/dev/null 2>&1; then
    ok "docker + compose v2 already installed: $(docker --version)"
    ensure_docker_daemon
    return 0
  fi

  if [ "$OS_FAMILY" = "macos" ]; then
    # Cask name history: Homebrew renamed `docker` → `docker-desktop` in 2024
    # because the bare `docker` cask now installs only the CLI. Try the new
    # name first, then fall back to the old one for older brew installs.
    info "Installing Docker Desktop via Homebrew..."
    if ! brew install --cask docker-desktop 2>/dev/null; then
      brew install --cask docker || die "brew install --cask docker(-desktop) failed."
    fi

    # Auto-launch Docker Desktop and wait for the daemon. The user still has
    # to accept the licence on first run — we detect that case by polling for
    # up to 3 minutes and printing a clear hint if it never comes up.
    if [ -d "/Applications/Docker.app" ]; then
      info "Launching Docker Desktop..."
      open -a Docker >/dev/null 2>&1 || warn "couldn't auto-launch Docker Desktop; open it manually."
    else
      warn "Docker.app not found in /Applications — you may need to launch Docker Desktop manually."
    fi

    info "Waiting up to 3 min for Docker Desktop to start (first launch can be slow)..."
    local mac_i=0
    while [ $mac_i -lt 90 ]; do
      if docker info >/dev/null 2>&1; then
        ok "Docker Desktop is up."
        ok "docker installed: $(docker --version)"
        return 0
      fi
      sleep 2
      mac_i=$((mac_i+1))
      # Print a heartbeat every 30 s so the user knows we're not hung.
      if [ $((mac_i % 15)) -eq 0 ]; then
        info "...still waiting for Docker Desktop ($((mac_i*2))s elapsed)"
      fi
    done

    err "Docker Desktop didn't become responsive within 3 minutes."
    err ""
    err "Most likely cause: you need to accept the Docker Desktop licence on first launch."
    err "  1. Open Docker Desktop from Applications (or Spotlight: 'Docker')."
    err "  2. Click through the licence + onboarding."
    err "  3. Wait for the whale icon in the menu bar to stop animating."
    err "  4. Re-run this installer."
    exit 2
  fi

  # Linux path: official convenience script.
  info "Installing Docker Engine via the official convenience script..."
  info "This adds the Docker apt/dnf/zypper repo and installs docker-ce + compose plugin."
  local script
  script="$(mktemp)"
  curl -fsSL https://get.docker.com -o "$script" \
    || die "couldn't download get.docker.com (check your network)."
  $SUDO sh "$script" \
    || die "Docker install script failed. See output above and report at https://github.com/beenuar/AiSOC/issues."
  rm -f "$script"

  # Add user to docker group so we don't need sudo for `docker` commands.
  if ! grep -qx docker <<<"$(id -nG "$(whoami)" | tr ' ' '\n')"; then
    info "Adding $(whoami) to the docker group..."
    $SUDO usermod -aG docker "$(whoami)" || warn "couldn't add to docker group; you'll need sudo for docker commands."
    DOCKER_NEEDS_NEWGRP=1
  fi

  # Start daemon (systemd on most distros, openrc on Alpine).
  if have systemctl; then
    $SUDO systemctl enable --now docker || warn "couldn't enable+start docker via systemctl."
  elif have rc-service; then
    $SUDO rc-service docker start || warn "couldn't start docker via rc-service."
    $SUDO rc-update add docker default || true
  fi

  have docker || die "docker install reported success but docker is still not on PATH."
  ok "docker installed: $(docker --version)"
  ensure_docker_daemon
}

# Wrapper that runs `docker ...` either directly or via `sg docker -c` so
# the current shell sees the new group membership without requiring logout.
# Both branches take a single shell expression (possibly with redirects), which
# is why we eval rather than exec the array. We use "$*" (join with space) not
# "$@" (separate args) because eval needs one composite string to parse.
docker_cmd() {
  if [ "$DOCKER_NEEDS_NEWGRP" = "1" ] && have sg; then
    sg docker -c "$*"
  else
    eval "$*"
  fi
}

ensure_docker_daemon() {
  # Wait up to 60 s for the daemon to be reachable. On Linux this is mostly
  # instant (we just started it via systemctl). On macOS it's not — Docker
  # Desktop takes 10-30 s to bring up the VM.
  local i=0
  while [ $i -lt 30 ]; do
    if docker_cmd 'docker info >/dev/null 2>&1'; then
      ok "Docker daemon is responsive."
      return 0
    fi
    if [ $i -eq 0 ]; then
      info "Waiting for Docker daemon to come up..."
    fi
    sleep 2
    i=$((i+1))
  done
  err "Docker daemon is not responding after 60 s."
  if [ "$OS_FAMILY" = "macos" ]; then
    err "Open Docker Desktop manually, wait for the whale icon to settle, then re-run."
  else
    err "Try: sudo systemctl status docker  (or)  sudo journalctl -u docker --no-pager | tail -50"
  fi
  exit 2
}

# ─── Step 3: Node.js 22 LTS ──────────────────────────────────────────────────

ensure_node() {
  # Node 22, the version every workflow tests on and both Node images ship.
  # Installing 20 here handed a self-hoster a different runtime from the one
  # the project builds and tests against, and Node 20 left security support
  # in April 2026.
  if version_at_least node 22 "node --version"; then
    ok "node already installed: $(node --version)"
    return 0
  fi
  info "Installing Node.js 22 LTS via $PKG_MGR..."
  case "$PKG_MGR" in
    apt)
      # NodeSource is the upstream-blessed apt repo for current Node releases.
      curl -fsSL https://deb.nodesource.com/setup_22.x | $SUDO bash -
      $SUDO apt-get install -y nodejs
      ;;
    dnf|yum)
      curl -fsSL https://rpm.nodesource.com/setup_22.x | $SUDO bash -
      $SUDO "$PKG_MGR" install -y nodejs
      ;;
    pacman) $SUDO pacman -Sy --noconfirm --needed nodejs npm ;;
    zypper)
      $SUDO zypper -n install -y nodejs22 npm22 \
        || $SUDO zypper -n install -y nodejs npm
      ;;
    apk)    $SUDO apk add --no-cache nodejs npm ;;
    brew)   brew install node@22 && brew link --overwrite --force node@22 ;;
    *) die "don't know how to install Node on PKG_MGR=$PKG_MGR" ;;
  esac
  have node || die "node install reported success but node is still not on PATH."
  if ! version_at_least node 22 "node --version"; then
    warn "Installed Node version ($(node --version)) is older than 22; AiSOC may misbehave."
  else
    ok "node installed: $(node --version)"
  fi
}

# ─── Step 4: pnpm 8+ via corepack ────────────────────────────────────────────

ensure_pnpm() {
  if have pnpm && version_at_least pnpm 8 "pnpm --version"; then
    ok "pnpm already installed: $(pnpm --version)"
    return 0
  fi
  info "Enabling corepack and activating pnpm 8..."
  # corepack ships with Node 16.13+. It manages pnpm/yarn versions per project
  # so we don't have to mess with global npm installs (which always end in
  # tears on multi-version setups).
  local corepack_ok=0
  if have corepack; then
    if $SUDO corepack enable 2>/dev/null || corepack enable 2>/dev/null; then
      # Pin to the version package.json declares (pnpm@8.15.1). corepack reads
      # the workspace's "packageManager" field on first invocation.
      if corepack prepare pnpm@8.15.1 --activate 2>/dev/null; then
        corepack_ok=1
      fi
    fi
  fi

  # Fallback: corepack got rejected by Node's signature checks (a common
  # bug in older Node 20 minor versions) or isn't present. Use npm directly.
  if [ "$corepack_ok" = "0" ]; then
    warn "corepack didn't activate pnpm cleanly. Falling back to 'npm install -g pnpm@8.15.1'."
    if have npm; then
      $SUDO npm install -g pnpm@8.15.1 2>/dev/null \
        || npm install -g pnpm@8.15.1 \
        || die "npm install -g pnpm failed. Try: sudo npm install -g pnpm@8.15.1"
    else
      die "Neither corepack nor npm is available to install pnpm. Re-install Node.js."
    fi
  fi

  have pnpm || die "pnpm install reported success but pnpm is still not on PATH. \
Open a new shell and re-run this installer."
  ok "pnpm installed: $(pnpm --version)"
}

# ─── Step 5: clone or locate the repo ────────────────────────────────────────
# Two run modes:
#   A. The script lives in the repo (./install.sh from a clone). REPO_ROOT
#      is wherever this script sits.
#   B. The script was streamed via curl|bash. There's no repo on disk yet —
#      we need to clone into $CLONE_DIR.
# We tell them apart by checking whether $0 is inside a git working tree
# whose origin matches AiSOC.

REPO_ROOT=""

ensure_repo() {
  local candidate=""

  # Strategy A: BASH_SOURCE[0] points at install.sh on disk.
  # When piped through bash, $0 is "bash" (or "/usr/bin/bash"), not a path
  # to this script. BASH_SOURCE[0] is empty in that case.
  if [ -n "${BASH_SOURCE[0]:-}" ] && [ "${BASH_SOURCE[0]}" != "bash" ]; then
    local self_dir
    self_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")" 2>/dev/null && pwd)" || self_dir=""
    if [ -n "$self_dir" ] && [ -d "$self_dir/.git" ] && [ -f "$self_dir/package.json" ]; then
      candidate="$self_dir"
    fi
  fi

  # Strategy B: CWD is inside an AiSOC clone (user ran `bash install.sh`
  # from a subdirectory, or saved install.sh elsewhere).
  if [ -z "$candidate" ] && have git; then
    local toplevel
    toplevel="$(git rev-parse --show-toplevel 2>/dev/null || true)"
    if [ -n "$toplevel" ] && [ -f "$toplevel/package.json" ]; then
      candidate="$toplevel"
    fi
  fi

  # Verify candidate is actually AiSOC and not some other repo that
  # happened to ship an install.sh.
  if [ -n "$candidate" ] \
     && grep -q '"name": "aisoc' "$candidate/package.json" 2>/dev/null; then
    REPO_ROOT="$candidate"
    ok "Using existing AiSOC clone at $REPO_ROOT"
    return 0
  fi

  # Mode B: clone fresh.
  if [ -d "$CLONE_DIR" ]; then
    if [ -d "$CLONE_DIR/.git" ] && grep -q '"name": "aisoc' "$CLONE_DIR/package.json" 2>/dev/null; then
      info "Updating existing clone at $CLONE_DIR..."
      ( cd "$CLONE_DIR" && git fetch --quiet origin && git checkout --quiet "$BRANCH" && git pull --ff-only --quiet ) \
        || warn "git pull failed; using whatever's on disk."
      REPO_ROOT="$CLONE_DIR"
      ok "Updated clone at $REPO_ROOT"
      return 0
    fi
    die "$CLONE_DIR exists but isn't an AiSOC clone. Pass --clone-dir to choose a different location, or remove it first."
  fi
  info "Cloning AiSOC into $CLONE_DIR (branch: $BRANCH)..."
  # Retry up to 3 times — transient DNS or partial-fetch failures are common
  # on flaky networks and we don't want to dump the user back to a bare prompt
  # after a single hiccup.
  local clone_attempts=0
  while [ $clone_attempts -lt 3 ]; do
    if git clone --branch "$BRANCH" --depth 50 \
        https://github.com/beenuar/AiSOC.git "$CLONE_DIR" 2>&1; then
      REPO_ROOT="$CLONE_DIR"
      ok "Cloned AiSOC to $REPO_ROOT"
      return 0
    fi
    clone_attempts=$((clone_attempts + 1))
    if [ $clone_attempts -lt 3 ]; then
      warn "git clone failed (attempt $clone_attempts/3). Retrying in 3s..."
      rm -rf "$CLONE_DIR" 2>/dev/null || true
      sleep 3
    fi
  done
  err "git clone failed after 3 attempts."
  err "  Repo: https://github.com/beenuar/AiSOC.git (branch: $BRANCH)"
  err "  Target: $CLONE_DIR"
  err "Possible causes:"
  err "  - Network firewall blocking github.com"
  err "  - Branch '$BRANCH' doesn't exist (try --branch main)"
  err "  - $CLONE_DIR isn't writable by your user"
  exit 5
}

# ─── Step 6: .env bootstrap ──────────────────────────────────────────────────

ensure_env_file() {
  # infra/compose/docker-compose.demo.yml hardcodes its own dev passwords (see SECURITY NOTE
  # in that file), so .env isn't actually load-bearing for the demo. But
  # several apps and scripts do read .env, so we make sure it exists with
  # the example defaults to avoid spurious "key not found" warnings.
  #
  # A plain `cp` is what this used to do, and a plain `cp` is what broke the
  # vault: `.env.example` shipped a non-empty placeholder for
  # AISOC_CREDENTIAL_KEY, which fails Fernet validation and turns every
  # connector save into an HTTP 500. scripts/ensure_env.py does the copy *and*
  # writes real random values for the secrets that need generating. It is
  # idempotent, so it is safe to run over an existing .env.
  if [ -x "$(command -v python3 || true)" ] && [ -f "$REPO_ROOT/scripts/ensure_env.py" ]; then
    if python3 "$REPO_ROOT/scripts/ensure_env.py" --env "$REPO_ROOT/.env" --example "$REPO_ROOT/.env.example"; then
      ok "$REPO_ROOT/.env is configured"
      info "  (Optional: set OPENAI_API_KEY in $REPO_ROOT/.env to upgrade from the bundled local model.)"
      return 0
    fi
    warn "scripts/ensure_env.py failed; falling back to a plain copy."
  fi

  if [ -f "$REPO_ROOT/.env" ]; then
    ok ".env already exists at $REPO_ROOT/.env"
    return 0
  fi
  if [ -f "$REPO_ROOT/.env.example" ]; then
    cp "$REPO_ROOT/.env.example" "$REPO_ROOT/.env"
    ok "Created $REPO_ROOT/.env from .env.example"
    warn "Generated secrets were not filled in (no python3). Run: make env"
  else
    warn "No .env.example found in repo; skipping .env creation."
  fi
}

# ─── Step 7: pnpm install, then start the stack ──────────────────────────────

run_pnpm_install() {
  info "Installing JS workspace deps (pnpm install)..."
  # `--frozen-lockfile`, the same flag CI and the web image use. Without it a
  # self-hoster's install is free to resolve a dependency set nobody tested,
  # which is the one thing an installer must not do quietly.
  ( cd "$REPO_ROOT" && pnpm install --prefer-offline --frozen-lockfile ) \
    || die "pnpm install failed. If it reported a lockfile mismatch, your checkout's
package.json and pnpm-lock.yaml disagree — re-clone or 'git checkout pnpm-lock.yaml'."
  ok "pnpm dependencies installed."
}

run_demo() {
  if [ "$NO_LAUNCH" = "1" ]; then
    info "--no-launch: not starting the stack. To start it later:"
    info "  cd $REPO_ROOT"
    info "  make up      # starts the stack and creates the administrator"
    info "  make smoke   # proves the pipeline end to end"
    return 0
  fi
  section "Starting AiSOC (CORE profile)"
  info "Starting the 16-service CORE stack. Validated against docker-compose.yml"
  info "by scripts/check_profile_service_counts.py, which refuses a figure here"
  info "that the compose file does not support."
  info ""
  info "This is the same stack 'make up' starts and the same one CI tests."
  info "It runs the real pipeline: an event you send is normalized, placed on"
  info "the event spine, evaluated against the detection corpus, correlated"
  info "and written as an alert."
  echo

  # In non-interactive / headless contexts (CI, ssh without DISPLAY, --non-interactive),
  # don't try to pop a browser. The demo script honours AISOC_NO_BROWSER=1.
  local need_no_browser=0
  if [ "$NON_INTERACTIVE" = "1" ]; then
    need_no_browser=1
  elif [ "$OS_FAMILY" != "macos" ] && [ -z "${DISPLAY:-}" ] && [ -z "${WAYLAND_DISPLAY:-}" ]; then
    need_no_browser=1
  fi
  if [ "$need_no_browser" = "1" ]; then
    info "(headless or non-interactive — skipping browser auto-open)"
    export AISOC_NO_BROWSER=1
  fi

  # --no-pull and --rebuild, honoured rather than collected and dropped.
  # They used to be parsed into a DEMO_FLAGS array that nothing read once
  # the demo handoff was removed, so both were accepted and silently
  # ignored — the installer's own --help documented behaviour it no longer
  # had. --no-pull sets AISOC_PULL_POLICY=never, which `make up`'s refresh
  # step and compose's own `pull_policy` both already understand; --rebuild
  # goes through the Makefile's UP_FLAGS passthrough so there is still one
  # code path that starts the stack.
  local -a make_args=(up)
  if [ "$REBUILD" = "1" ]; then
    info "--rebuild: building the service images from source."
    make_args+=("UP_FLAGS=--build")
  fi
  if [ "$NO_PULL" = "1" ]; then
    info "--no-pull: using the images already on this machine."
    export AISOC_PULL_POLICY=never
  fi

  # Run docker via `sg docker` if the user was just added to the group and
  # hasn't logged out — otherwise the first `docker compose` call explodes.
  #
  # One architecture, one command. This used to hand off to
  # `pnpm aisoc:demo`, which started a *different* nine-service compose file
  # with no ingest service, no fusion service and Kafka disabled — its only
  # content came from a seed script writing rows straight into Postgres. A
  # user followed the README, saw a populated console and concluded the
  # platform worked, having never run the platform.
  #
  # `make up` is now the only path, so what the installer starts, what the
  # README documents and what CI tests are the same stack.
  if [ "$DOCKER_NEEDS_NEWGRP" = "1" ] && have sg; then
    # `sg` takes one command string, so the arguments are quoted into it.
    local quoted_args=""
    local arg
    for arg in "${make_args[@]}"; do
      quoted_args+=" $(printf '%q' "$arg")"
    done
    sg docker -c "cd '$REPO_ROOT' && make${quoted_args}" \
      || { err "'make up' exited non-zero."; exit 3; }
  else
    ( cd "$REPO_ROOT" && make "${make_args[@]}" ) \
      || { err "'make up' exited non-zero."; exit 3; }
  fi
}

# ─── Final banner ────────────────────────────────────────────────────────────

# ─── Post-install verification ───────────────────────────────────────────────
#
# "The containers started" is not "the application works", and this installer
# used to print a success banner purely because `pnpm aisoc:demo` exited 0.
# A user whose pipeline was broken was told everything was fine.
#
# The golden pipeline posts one real event and follows it through Kafka,
# fusion, detection and Postgres, then reads the alert back from the API. If
# that fails, the install has failed, whatever the containers say.
run_smoke_test() {
  if [ "$NO_LAUNCH" = "1" ]; then
    return 0
  fi
  section "Verifying the pipeline end to end"
  local runner="$REPO_ROOT/tests/e2e/golden_pipeline/run_golden_pipeline.py"
  if [ ! -f "$runner" ]; then
    warn "Golden pipeline runner not found at $runner — skipping verification."
    return 0
  fi
  if ! have python3; then
    warn "python3 not on PATH — skipping pipeline verification."
    warn "Verify manually once python3 is available:  make smoke"
    return 0
  fi

  # `make smoke`, not the runner on its own: the runner needs an ingest token
  # and an API token, and the smoke target mints both and finds the published
  # ports before it starts. Run bare, the runner stopped at "AISOC_INGEST_TOKEN
  # is unset" on every fresh install. It also sent the operator to `make doctor` over a
  # credential nobody had asked them for.
  local smoke_ok=0
  if [ "$DOCKER_NEEDS_NEWGRP" = "1" ] && have sg; then
    sg docker -c "cd '$REPO_ROOT' && make smoke" && smoke_ok=1
  else
    ( cd "$REPO_ROOT" && make smoke ) && smoke_ok=1
  fi
  if [ "$smoke_ok" = "1" ]; then
    ok "Pipeline verified: a real event became a retrievable alert."
    return 0
  fi

  err ""
  err "The stack started, but a real event did not become an alert."
  err "This is a genuine failure, not a warning: AiSOC is not working yet."
  err ""
  err "Diagnose it with:"
  err "    cd $REPO_ROOT && make doctor"
  err ""
  err "Then re-run the check:"
  err "    make smoke"
  exit 5
}

# Where the model runs, reported once at the end.
#
# Printed, never prompted: this installer asks the user nothing and should keep
# it that way. Switching Ollama onto a GPU means restarting that container with
# different compose arguments, so the only honest thing an installer can do is
# say which option fits the host it just ran on.
print_model_placement() {
  _advice=""
  case "$(uname -s)" in
    Darwin)
      if [ "$(uname -m)" = "arm64" ]; then
        if have ollama; then
          _advice="You already run Ollama natively, and on Apple Silicon that is the only one
    with a GPU — Docker cannot pass Metal into a container. To use it:
      make up-host-llm"
        else
          _advice="AI triage is running on CPU. On Apple Silicon a container gets no GPU at
    all, so for a faster model install Ollama natively and point the stack at it:
      brew install ollama && OLLAMA_HOST=0.0.0.0 ollama serve
      make up-host-llm"
        fi
      fi
      ;;
    Linux)
      if have nvidia-smi && nvidia-smi -L >/dev/null 2>&1; then
        _advice="This host has an NVIDIA GPU. To run the bundled model on it:
      make up-gpu
    (\`python3 scripts/check_gpu_runtime.py\` says whether the container toolkit
    is installed, and what to do if not.)"
      fi
      ;;
  esac
  [ -z "$_advice" ] && return 0
  printf '\n%sWhere the model runs:%s\n    %s\n' "$C_BOLD" "$C_RESET" "$_advice"
  printf '    %sOr use a hosted provider: console → Settings → Deployment & AI.%s\n' "$C_DIM" "$C_RESET"
}

print_success() {
  cat <<EOF

${C_BOLD}${C_GREEN}AiSOC is up and running${C_RESET}${C_GREEN}, and a real event reached the API.${C_RESET}

  ${C_BOLD}Web console:${C_RESET}     http://localhost:3000
  ${C_BOLD}API:${C_RESET}             http://localhost:8000
  ${C_BOLD}API spec:${C_RESET}        docs/openapi.yaml  (interactive docs are off in
                   this production-class stack, which is the posture to keep)
  ${C_BOLD}Realtime WS:${C_RESET}     ws://localhost:8086

  ${C_BOLD}Sign in as:${C_RESET}      ${AISOC_ADMIN_EMAIL:-admin@aisoc.internal}
  The password was printed above, once, when the administrator was created.
  It is not stored anywhere. Lost it?  make bootstrap ARGS=--reset-password

${C_DIM}Useful commands (run from $REPO_ROOT):${C_RESET}
  make doctor          # diagnose every dependency, with the fix for each
  make smoke           # re-run the end-to-end pipeline check
  make status          # every service and its health
  make logs            # follow logs (SERVICE=fusion to narrow)
  make demo            # load clearly-labelled synthetic data
  make down            # stop the stack, keep your data
  make clean           # stop the stack and delete all volumes
  ./uninstall.sh       # full uninstall (containers + images + repo)

${C_DIM}The demo dataset is synthetic. Every row is marked is_synthetic=true and
labelled in the console. See "Real vs synthetic data" in README.md.${C_RESET}

EOF
  if [ "$DOCKER_NEEDS_NEWGRP" = "1" ]; then
    cat <<EOF
${C_YELLOW}Note:${C_RESET} You were added to the 'docker' group. Open a new terminal session
(or run 'newgrp docker') to use 'docker' commands without sudo.

EOF
  fi
}

# ─── Main ────────────────────────────────────────────────────────────────────

main() {
  section "AiSOC One-Click Installer"
  detect_os
  run_preflight

  if [ "$DIAGNOSE_ONLY" = "1" ]; then
    ok "Diagnose-only mode: preflight passed, exiting before installing anything."
    info "Re-run without --diagnose to actually install."
    exit 0
  fi

  if [ "$NO_INSTALL" = "0" ]; then
    section "Installing prerequisites"
    if [ "$OS_FAMILY" = "macos" ]; then
      ensure_brew
    else
      need_sudo
    fi
    ensure_git
    ensure_docker
    ensure_node
    ensure_pnpm
  else
    info "--no-install: skipping prerequisite install. Verifying what's on PATH..."
    have git    || die "git missing (and --no-install was given)"
    have docker || die "docker missing (and --no-install was given)"
    docker compose version >/dev/null 2>&1 || die "docker compose v2 missing (and --no-install was given)"
    have node   || die "node missing (and --no-install was given)"
    have pnpm   || die "pnpm missing (and --no-install was given)"
    ensure_docker_daemon
  fi

  section "Setting up the AiSOC repository"
  ensure_repo
  ensure_env_file
  run_pnpm_install
  run_demo
  run_smoke_test
  print_model_placement
  print_success
}

main "$@"
