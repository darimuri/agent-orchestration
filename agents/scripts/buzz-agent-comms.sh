#!/usr/bin/env bash
set -euo pipefail

readonly buzz_bin="${HOME}/.local/libexec/darimuri-agent-orchestration/buzz"
readonly key_file="${BUZZ_OWNER_KEY_FILE:-/home2/dormael/buzz/owner-private-key.hex}"
readonly relay_url="${BUZZ_RELAY_URL:-wss://buzz.darimuri.me}"
readonly channel_id="${BUZZ_AGENT_CHANNEL_ID:-e04d48c5-f100-4e75-9362-aaac11094227}"

die() {
  printf 'buzz-agent-comms: %s\n' "$*" >&2
  exit 2
}

usage() {
  cat <<'EOF'
Usage:
  buzz-agent-comms send <dispatcher-planner|developer-a|reviewer-a|host-operator> <message|- >
  buzz-agent-comms reply <agent> <root-event-id> <message|- >
  buzz-agent-comms get [limit]
  buzz-agent-comms thread <root-event-id> [limit]
  buzz-agent-comms search <query> [limit]

The owner key is read from a private file and is never accepted on the command line.
Only message read/send operations are exposed.
EOF
}

agent_pubkey() {
  case "$1" in
    dispatcher-planner)
      printf '%s' '3af4f4d13c5b63f2aa8e3ef6ac5372220ef20bb935581893494c0c01fcc3ad0e'
      ;;
    developer-a)
      printf '%s' '9c2c61064c234cd3bf2af94ba98d6e222e0b44bac46fd79c47c7193d3cf7bccf'
      ;;
    reviewer-a)
      printf '%s' '2984493bb58a7c10e7c23ac058f79feaee799a73aed3e5c9a5ba3f0c19e7c739'
      ;;
    host-operator)
      printf '%s' 'd7b77df95ee4c3b068a67f01136ed689aad039afd33fc7aed5045708648b68a2'
      ;;
    *)
      die "unknown agent: $1"
      ;;
  esac
}

[[ -x "${buzz_bin}" ]] || die "Buzz CLI is missing: ${buzz_bin}"
[[ -r "${key_file}" ]] || die "owner key is missing or unreadable: ${key_file}"
[[ "$(stat -c '%a' "${key_file}")" == 600 ]] \
  || die "owner key must have mode 0600: ${key_file}"

export BUZZ_RELAY_URL="${relay_url}"
export BUZZ_PRIVATE_KEY="$(tr -d '\r\n' <"${key_file}")"
[[ "${BUZZ_PRIVATE_KEY}" =~ ^[0-9a-f]{64}$ ]] || die "owner key file is invalid"

command_name="${1:-}"
case "${command_name}" in
  send)
    (($# == 3)) || die "send requires: agent message|-"
    pubkey="$(agent_pubkey "$2")"
    exec "${buzz_bin}" messages send \
      --channel "${channel_id}" --mention "${pubkey}" --content "$3"
    ;;
  reply)
    (($# == 4)) || die "reply requires: agent root-event-id message|-"
    [[ "$3" =~ ^[0-9a-f]{64}$ ]] || die "invalid root event id"
    pubkey="$(agent_pubkey "$2")"
    exec "${buzz_bin}" messages send \
      --channel "${channel_id}" --reply-to "$3" \
      --mention "${pubkey}" --content "$4"
    ;;
  get)
    (($# <= 2)) || die "get accepts only an optional limit"
    exec "${buzz_bin}" messages get \
      --channel "${channel_id}" --limit "${2:-30}"
    ;;
  thread)
    (($# >= 2 && $# <= 3)) || die "thread requires: root-event-id [limit]"
    [[ "$2" =~ ^[0-9a-f]{64}$ ]] || die "invalid root event id"
    exec "${buzz_bin}" messages thread \
      --channel "${channel_id}" --event "$2" --limit "${3:-50}"
    ;;
  search)
    (($# >= 2 && $# <= 3)) || die "search requires: query [limit]"
    exec "${buzz_bin}" messages search --query "$2" --limit "${3:-30}"
    ;;
  -h|--help|help|'')
    usage
    ;;
  *)
    die "unsupported command: ${command_name}"
    ;;
esac
