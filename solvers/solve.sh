#!/usr/bin/env bash
# pow-captcha solver (bash).
#
# bcrypt is not available in pure bash at any practical speed, so this script delegates the
# expensive hash to the best available implementation on the machine, in order:
#   1. node  (+ bcryptjs or bcrypt module)
#   2. php   (CRYPT_BLOWFISH via crypt())
#   3. python3 (+ the `bcrypt` module)
#
# Usage:
#   solve.sh [--max-attempts N] < challenge.json > solution.json
#   solve.sh --help
set -euo pipefail

max_attempts=-1
input=""

while (($#)); do
  case "$1" in
    --max-attempts | -m) max_attempts="$2"; shift 2 ;;
    --help | -h) echo "usage: solve.sh [--max-attempts N] < challenge.json" && exit 0 ;;
    -) input="-"; shift ;;
    --) shift ;;
    *) input="$1"; shift ;;
  esac
done

if [[ -z "$input" || "$input" = "-" ]]; then
  challenge="$(cat)"
else
  challenge="$(cat "$input")"
fi

json_str() { sed -n "s/.*\"$1\":\"\([^\"]*\)\".*/\1/p" <<<"$challenge" | head -n1; }
json_num() { sed -n "s/.*\"$1\":\([0-9]*\).*/\1/p" <<<"$challenge" | head -n1; }

salt="$(json_str salt)"
cost="$(json_num cost)"
size="$(json_num size)"
expires_at="$(json_num expires_at)"
ctype="$(json_str captcha_type)"
sig="$(json_str token_signature)"

[[ -n "$salt" && -n "$cost" && -n "$size" ]] || { echo "error: malformed challenge" >&2; exit 1; }

# --- pick a bcrypt provider ---
provider=""
if command -v node >/dev/null 2>&1; then
  provider="node"
elif command -v php >/dev/null 2>&1; then
  provider="php"
elif command -v python3 >/dev/null 2>&1; then
  provider="python3"
else
  echo "error: no bcrypt provider found (install node+bcryptjs, php, or python3+bcrypt)" >&2
  exit 1
fi

bcrypt_hash() {
  local password="$1" prefix="$2"
  case "$provider" in
    node)
      node -e 'let b;try{b=require("bcryptjs")}catch(e){b=require("bcrypt")};process.stdout.write(b.hashSync(process.argv[1],process.argv[2]))' \
        "$password" "$prefix" ;;
    php)
      php -r 'echo crypt($argv[1], $argv[2]);' "$password" "$prefix" ;;
    python3)
      python3 -c 'import sys,bcrypt;print(bcrypt.hashpw(sys.argv[1].encode(),sys.argv[2].encode()).decode())' \
        "$password" "$prefix" ;;
  esac
}

nonce=0
while :; do
  prefix="\$2b\$$(printf '%02d' "$cost")\$$salt"
  hash="$(bcrypt_hash "$salt:$nonce" "$prefix")"
  body="${hash##*\$}"
  checksum="${body:22:31}"

  lead=0
  while [[ "${checksum:$lead:1}" = "." ]]; do lead=$((lead + 1)); done

  trail=0
  while (( trail < 31 )) && [[ "${checksum:$((30 - trail)):1}" = "." ]]; do trail=$((trail + 1)); done

  ok=0
  case "$ctype" in
    prefix) (( lead >= size )) && ok=1 ;;
    suffix) (( trail >= size )) && ok=1 ;;
    *) if (( lead == size )) && [[ "${checksum:$size:1}" != "." ]]; then ok=1; fi ;;
  esac

  if (( ok )); then
    printf '{"hash":"%s","salt":"%s","captcha_type":"%s","size":%s,"cost":%s,"expires_at":%s,"token_signature":"%s","answer":%s}\n' \
      "$hash" "$salt" "$ctype" "$size" "$cost" "$expires_at" "$sig" "$nonce"
    exit 0
  fi

  nonce=$((nonce + 1))
  if (( max_attempts >= 0 && nonce > max_attempts )); then
    echo "error: no solution within $max_attempts attempts" >&2
    exit 1
  fi
done
