#!/usr/bin/env bash
# tools/push.sh — push to origin using gh's keyring credential.
#
# Why: the Hermes-bundled git (ucrt64, 2.56.x) stalls ~25s per credential
# lookup through its helper-selector path and sometimes drops the answer,
# which makes plain `git push` hang against private repos. This script
# fetches the token from `gh auth git-credential` (git protocol handshake
# on stdin) and pushes through an authenticated URL. The token is passed
# only in-memory — it is never written to .git/config or any file.
#
# Usage:  tools/push.sh [refspec]     (default: HEAD)
set -euo pipefail
cd "$(dirname "$0")/.."

CRED=$(printf 'protocol=https\nhost=github.com\n\n' | gh auth git-credential get 2>/dev/null)
PASS=$(printf '%s\n' "$CRED" | sed -n 's/^password=//p')
if [ -z "$PASS" ]; then
    echo "no github credential from gh — run: gh auth login" >&2
    exit 1
fi
ORIGIN=$(git remote get-url origin)
case "$ORIGIN" in
    https://*)
        HOST_PATH="${ORIGIN#https://}"
        HOST_PATH="${HOST_PATH#*@}"
        URL="https://x-access-token:${PASS}@${HOST_PATH}"
        ;;
    *)
        URL="$ORIGIN"
        ;;
esac
# -c credential.helper= : skip git's helper-selector STORE step after the
# push — spawning sh.exe through the WindowsApps alias stalls ~25-50s there
# and the whole push hangs before exiting.
git -c credential.helper= push "$URL" "${1:-HEAD}" 2>&1 | while IFS= read -r line; do
    printf '%s\n' "${line//"$PASS"/***}"
done
