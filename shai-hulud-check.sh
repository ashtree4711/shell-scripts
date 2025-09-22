#!/usr/bin/env bash
set -euo pipefail

# shai-hulud-check.sh
# Best-effort local scanner for potential indicators of the "Shai-Hulud" npm supply-chain attack.
# It does NOT contact the internet. It scans the current project directory (and some temp paths) for IOCs and suspicious behaviors.
#
# What it does:
#  1) Lists dependencies from package.json and lockfiles (best-effort) and highlights packages with "postinstall" scripts.
#  2) Greps node_modules for suspicious postinstall behaviors (curl/wget to external endpoints, gh api, trufflehog, IMDS access).
#  3) Looks for known IOCs (filenames/strings): "Shai-Hulud", "-migration" repo suffix, "Shai-Hulud Migration",
#     webhook.site UUID pattern, files like /tmp/processor.sh, /tmp/migrate-repos.sh.
#  4) Scans .github/workflows for suspicious steps (exfiltration, gh api, making repos public).
#  5) Warns if npm tokens are present in .npmrc or env vars (NPM_TOKEN).
#
# Usage:
#   1) Place this script at the root of your JS/TS project (where package.json is).
#   2) Run: bash shai-hulud-check.sh
#   3) Optional: supply a file with known bad packages (one per line, format "name@version" or just "name"):
#      bash shai-hulud-check.sh bad-packages.txt
#
# Exit code is 0 even if findings exist; read the "RESULT" at the end.
#
# DISCLAIMER: This is a best-effort heuristic scanner. Always rotate tokens and check logs if you suspect compromise.

BADLIST_FILE="${1:-}"
PROJECT_ROOT="$(pwd)"
REPORT_FILE="${REPORT_FILE:-./shai-hulud-report.txt}"
RESULT="OK"

# Basic helpers
header() { echo -e "\n==== $* ===="; }
sep() { printf -- '%.0s-' {1..60}; echo; }
note() { echo "[*] $*"; }
warn() { echo "[!] $*"; RESULT="POTENTIAL_FINDINGS"; }
found() { echo "[+] $*"; RESULT="POTENTIAL_FINDINGS"; }

echo "Shai-Hulud npm Supply-Chain Quick Check"
sep
echo "Project: $PROJECT_ROOT"
date

# 0) Environment quick info
header "Environment"
node -v 2>/dev/null || echo "node: not found"
npm -v 2>/dev/null || echo "npm: not found"
jq -V 2>/dev/null || echo "jq: not found (optional)"
gh --version >/dev/null 2>&1 && echo "gh: found" || echo "gh: not found (optional)"
sep

# 1) Dependencies & postinstall scripts
header "Dependencies & postinstall scripts"
if [[ -f package.json ]]; then
  echo "package.json present."
  # List direct deps
  if command -v jq >/dev/null 2>&1; then
    echo "- Direct dependencies:"
    jq -r '.dependencies // {} | to_entries[] | "\(.key)@\(.value)"' package.json 2>/dev/null || true
    echo "- Direct devDependencies:"
    jq -r '.devDependencies // {} | to_entries[] | "\(.key)@\(.value)"' package.json 2>/dev/null || true
  else
    echo "jq not available; showing raw dependency blocks:"
    grep -E '"(dependencies|devDependencies)"\s*:\s*\{' -n package.json -A 100 | head -n 80 || true
  fi

  # Detect postinstall in top-level scripts
  if grep -q '"postinstall"\s*:' package.json; then
    found "Top-level postinstall script present in package.json"
    grep -n '"postinstall"\s*:' package.json || true
  else
    note "No top-level postinstall script found in package.json"
  fi
else
  warn "No package.json found at project root."
fi

# 2) node_modules scanning
header "node_modules scan (suspicious postinstall, exfil patterns)"
if [[ -d node_modules ]]; then
  # Find package.json files that have postinstall
  mapfile -t POSTINSTALL_PKGS < <(grep -Rl --exclude-dir='.bin' --include='package.json' '"postinstall"\s*:' node_modules 2>/dev/null || true)
  if (( ${#POSTINSTALL_PKGS[@]} > 0 )); then
    found "Packages with postinstall scripts detected (${#POSTINSTALL_PKGS[@]}):"
    printf '%s\n' "${POSTINSTALL_PKGS[@]}"
  else
    note "No postinstall scripts found in node_modules (or not searchable)."
  fi

  # Suspicious strings typical for exfil/worm-like behavior
  declare -a PATTERNS=(
    "webhook.site/"
    "Shai-Hulud"
    "Shai Hulud"
    "-migration"
    "TruffleHog"
    "trufflehog"
    "gh api"
    "gh repo"
    "gh workflow"
    "git push --mirror"
    "git clone --mirror"
    "IMDS"
    "169.254.169.254"   # AWS/Azure/GCP IMDS
    "metadata.google.internal"
    "169.254.170.2"     # AWS ECS IMDS
    "curl -X POST"
    "wget http"
    "powershell -Command"
    "/tmp/processor.sh"
    "/tmp/migrate-repos.sh"
  )

  SUSPICIOUS_FOUND=0
  for P in "${PATTERNS[@]}"; do
    if grep -RIl --binary-files=without-match --exclude-dir='.bin' "$P" node_modules >/dev/null 2>&1; then
      found "Suspicious pattern in node_modules: $P"
      grep -RIn --exclude-dir='.bin' "$P" node_modules | head -n 20
      SUSPICIOUS_FOUND=1
    fi
  done
  [[ $SUSPICIOUS_FOUND -eq 0 ]] && note "No suspicious patterns matched in node_modules."
else
  warn "node_modules directory not found. Consider running 'npm ci' (in a clean, isolated environment) to inspect installed packages."
fi

# 3) Known IOCs in filesystem
header "Filesystem IOC scan"
# Known filenames/paths
declare -a IOC_PATHS=(
  "/tmp/processor.sh"
  "/tmp/migrate-repos.sh"
)
for F in "${IOC_PATHS[@]}"; do
  if [[ -f "$F" ]]; then
    found "IOC file exists: $F"
    ls -l "$F" || true
    echo "--- $F preview (head) ---"
    head -n 50 "$F" || true
  else
    note "Not found: $F"
  fi
done

# 4) .github/workflows scan
header ".github/workflows scan"
if [[ -d .github/workflows ]]; then
  mapfile -t WF < <(ls .github/workflows/* 2>/dev/null || true)
  if (( ${#WF[@]} > 0 )); then
    echo "Found workflows:"
    printf '%s\n' "${WF[@]}"
    # Scan for suspicious tokens
    WF_PATTERNS=(
      "webhook.site/"
      "Shai-Hulud"
      "Shai Hulud"
      "gh api"
      "gh repo"
      "git push --mirror"
      "git clone --mirror"
      "create repo"
      "public: true"
      "visibility: public"
    )
    WF_SUSP=0
    for P in "${WF_PATTERNS[@]}"; do
      if grep -RIn "$P" .github/workflows >/dev/null 2>&1; then
        found "Suspicious workflow pattern: $P"
        grep -RIn "$P" .github/workflows | head -n 20
        WF_SUSP=1
      fi
    done
    [[ $WF_SUSP -eq 0 ]] && note "No suspicious patterns in workflows."
  else
    note "No workflow files found."
  fi
else
  note ".github/workflows directory not present."
fi

# 5) Git history hints (optional quick grep)
header "Git working tree quick grep"
if command -v git >/dev/null 2>&1; then
  if git rev-parse --is-inside-work-tree >/dev/null 2>&1; then
    if git log --since="2025-09-01" --oneline | grep -Eiq "Shai[- ]?Hulud|migration"; then
      found "Git history mentions 'Shai-Hulud' or 'migration' since 2025-09-01"
      git log --since="2025-09-01" --oneline | grep -Ei "Shai[- ]?Hulud|migration" | head -n 50 || true
    else
      note "No obvious mentions in recent git log."
    fi
  else
    note "Not a git repo."
  fi
fi

# 6) Tokens in config / env
header "Token exposure checks"
if [[ -f .npmrc ]]; then
  if grep -Eq '(_authToken|:_authToken)' .npmrc; then
    warn ".npmrc contains an npm auth token. Ensure it wasn't exfiltrated; rotate if necessary."
    grep -n '(_authToken|:_authToken)' .npmrc || true
  else
    note ".npmrc has no obvious token entry."
  fi
else
  note ".npmrc not present."
fi

if env | grep -q '^NPM_TOKEN='; then
  warn "Environment variable NPM_TOKEN is set. Rotate token if compromise suspected."
fi

# 7) Optional: Compare against known-bad package list
if [[ -n "$BADLIST_FILE" && -f "$BADLIST_FILE" ]]; then
  header "Compare against known-bad package list: $BADLIST_FILE"
  if [[ -f package-lock.json ]]; then
    if command -v jq >/dev/null 2>&1; then
      note "Scanning package-lock.json with jq..."
      while IFS= read -r BAD; do
        [[ -z "$BAD" ]] && continue
        NAME="${BAD%@*}"
        VER_SPEC="${BAD#*@}"
        if [[ "$VER_SPEC" == "$BAD" ]]; then
          # only name given
          if jq -e --arg name "$NAME" '
              (.packages // {}) as $pkgs |
              [ keys[] | select(endswith("/"+$name)) ] | length > 0
            ' package-lock.json >/dev/null; then
            found "Bad package name present: $NAME (package-lock.json)"
          fi
        else
          if jq -e --arg name "$NAME" --arg ver "$VER_SPEC" '
              (.packages // {}) as $pkgs |
              any($pkgs[]?; (.name == $name and .version == $ver))
            ' package-lock.json >/dev/null; then
            found "Bad package version present: $NAME@$VER_SPEC (package-lock.json)"
          fi
        fi
      done < "$BADLIST_FILE"
    else
      warn "jq not available; skipping precise lockfile check against $BADLIST_FILE."
    fi
  else
    warn "package-lock.json not found; cannot compare against bad list precisely."
  fi
fi

# Summarize
sep
echo "RESULT: $RESULT"
echo "If RESULT is 'POTENTIAL_FINDINGS', please assume risk and rotate tokens (npm/GitHub), clean installs ('rm -rf node_modules && npm cache clean --force && npm ci'), and review audit logs in GitHub/CI."
echo "Report generated at $(date)"

# Also save to file
{
  echo "Shai-Hulud npm Supply-Chain Quick Check"
  sep
  echo "Project: $PROJECT_ROOT"
  date
  echo "RESULT: $RESULT"
} > "$REPORT_FILE"
echo "Report header saved to $REPORT_FILE"
