#!/usr/bin/env bash
# askpass.sh - answer git's credential prompt from the saved token file.
#
# Git calls this with a prompt string on stdin/argv; we only ever answer the
# password prompt. The token is read from a 600 file, never from argv, so it
# cannot leak into `ps` or the shell history.
set -u
prompt="${1:-}"
case "$prompt" in
    *[Pp]assword*) ;;
    *) echo ""; exit 0 ;;
esac
tok=""
for f in "${KERNIST_GITHUB_TOKEN_FILE:-$HOME/.config/kernist/github-token}"; do
    [ -r "$f" ] && tok="$(tr -d '[:space:]' < "$f")" && break
done
[ -n "$tok" ] || { echo "askpass: no token file" >&2; exit 1; }
printf '%s\n' "$tok"
