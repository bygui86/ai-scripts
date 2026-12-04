#!/usr/bin/env bash
# Store Kubernetes Secrets as 1Password items.
#
# Sources:
#   - documents with kind: Secret (multi-document files supported)
#   - kustomize secretGenerator entries (files, envs, env, literals)
# One secret or generator entry becomes one item, titled
# "<path>_<name>": the file path relative to DIR, without "overlays/<env>/"
# and ".yaml"/".yml", with "/" replaced by "_".
# Exception: a secret with several files becomes one Secure Note per file,
# titled "<path>_<name>-<file key>", plus "<path>_<name>" for its other keys.
# The vault comes from the overlay env in the path: .../overlays/<env>/...
# No env or unknown env in the path: the default vault (OP_VAULT_DEFAULT).
# Missing files, binary data: skipped and reported.
# An item with the same title already in the vault: skipped and reported.
# SSH keys: the op CLI cannot import them natively, so by default they are
# skipped and reported as IMPORT_MANUALLY (import in the desktop app).
# Secret values travel through pipes, not command lines. One exception:
# extra fields of TLS Document items (e.g. expiringDate) are set with op
# assignment statements, because op ignores them in JSON edits of Documents.
#
# Progress goes to stderr, the summary table to stdout.
#
# Usage: ./secrets-to-1pass.sh [--dry-run] [--debug] [--import-ssh-key] DIR
#   --dry-run         read vaults, print the plan, write nothing
#   --debug           print every op call, a redacted view of its JSON input
#                     (labels, types, value lengths; never values) and op's stderr
#   --import-ssh-key  create SSH Key items anyway: private key as a concealed
#                     field, public key, fingerprint and key type from ssh-keygen
# Env:   OP_ACCOUNT, OP_VAULT_TEST, OP_VAULT_PROD, OP_VAULT_CICD,
#        OP_VAULT_DEFAULT
# Requires: bash 4+, op 2.x, mikefarah yq v4, jq 1.6+,
#           ssh-keygen (with --import-ssh-key)

set -euo pipefail

ENVS=(test prod cicd)
DRY_RUN=0
DEBUG=0
IMPORT_SSH=0
ROOT=""

usage() { echo "usage: $0 [--dry-run] [--debug] [--import-ssh-key] DIR" >&2; exit 2; }
die() { echo "error: $*" >&2; exit 1; }
log() { echo "$*" >&2; }
debug() { if ((DEBUG)); then echo "[debug] $*" >&2; fi; }

((BASH_VERSINFO[0] >= 4)) || die "bash 4+ required"

while [[ $# -gt 0 ]]; do
  case "$1" in
    --dry-run) DRY_RUN=1 ;;
    --debug) DEBUG=1 ;;
    --import-ssh-key) IMPORT_SSH=1 ;;
    -h | --help) usage ;;
    -*) echo "error: unknown option $1" >&2; usage ;;
    *) [[ -z "$ROOT" ]] || usage; ROOT="$1" ;;
  esac
  shift
done
[[ -n "$ROOT" ]] || usage
[[ -d "$ROOT" ]] || die "'$ROOT' is not a directory"
# Absolute, so the env is found even when DIR is inside an overlay.
ROOT=$(cd "$ROOT" && pwd)

for t in op yq jq; do
  command -v "$t" >/dev/null 2>&1 || die "$t not found in PATH"
done
if ((IMPORT_SSH)); then
  command -v ssh-keygen >/dev/null 2>&1 || die "ssh-keygen not found in PATH (needed by --import-ssh-key)"
fi
yq --version 2>&1 | grep -q mikefarah || die "yq must be mikefarah/yq v4"
[[ -n "${OP_ACCOUNT:-}" ]] || die "OP_ACCOUNT is not set"
export OP_ACCOUNT

TMP=$(mktemp -d)
chmod 700 "$TMP"
trap 'rm -rf "$TMP"' EXIT
: >"$TMP/errors"

# Redacted view of an op JSON input, for --debug.
REDACT='{title, category, fields: [.fields[]? | {label: (.label // .id), type,
  value: (if .value == null then null else "<\(.value | tostring | length) chars>" end)}],
  files: [.files[]? | .name]}'

# Run op. Callers must give stdin explicitly: a pipe with JSON, or
# </dev/null. op parses any piped stdin as JSON, so an inherited pipe breaks it.
# On failure, op's stderr is appended to $TMP/errors (read by last_error).
run_op() {
  local err rc=0 in
  err=$(mktemp "$TMP/err.XXXXXX")
  debug "op $(redact_args "$@")"
  if ((DEBUG)) && [[ -p /dev/stdin || -f /dev/stdin ]]; then
    in=$(cat; printf x)
    in="${in%x}"
    debug "  stdin: $(printf '%s' "$in" | jq -c "$REDACT" 2>/dev/null || echo "non-JSON, ${#in} bytes")"
    printf '%s' "$in" | op "$@" 2>"$err" || rc=$?
  else
    op "$@" 2>"$err" || rc=$?
  fi
  if ((rc)); then
    printf 'op %s %s: %s\n' "$1" "$2" "$(oneline <"$err")" >>"$TMP/errors"
    debug "  failed, rc=$rc: $(oneline <"$err")"
  elif [[ -s "$err" ]]; then
    debug "  stderr: $(oneline <"$err")"
  fi
  rm -f "$err"
  return "$rc"
}

last_error() { tail -n 1 "$TMP/errors"; }

# op argv for --debug: values of field assignments ("label[type]=value")
# become "<N chars>". File assignments keep their temp path.
redact_args() {
  local a head out=()
  for a in "$@"; do
    if [[ "$a" == *"]="* && "$a" != *"[file]="* ]]; then
      head="${a%%]=*}"
      out+=("$head]=<$((${#a} - ${#head} - 2)) chars>")
    else
      out+=("$a")
    fi
  done
  printf '%s' "${out[*]}"
}

# Join stdin lines into one line, without a trailing space.
oneline() { tr -s '\n' ' ' | sed 's/ *$//'; }

# Vault per env, plus "default" for paths without a known env.
# Also a cache of existing item titles per vault.
declare -A VAULT
for e in "${ENVS[@]}" default; do
  var="OP_VAULT_${e^^}"
  [[ -n "${!var:-}" ]] || die "$var is not set"
  VAULT[$e]="${!var}"
  log "Loading vault '${VAULT[$e]}' for env $e"
  run_op vault get "${VAULT[$e]}" </dev/null >/dev/null ||
    die "cannot access vault '${VAULT[$e]}' ($var): $(last_error)"
  run_op item list --vault "${VAULT[$e]}" --format json </dev/null |
    jq -r '.[].title' >"$TMP/titles.$e" ||
    die "cannot list items in vault '${VAULT[$e]}': $(last_error)"
  log "  $(wc -l <"$TMP/titles.$e" | tr -d ' ') existing items"
done

# Report rows: status|env|name|category|source|note
# Each row also prints one progress line.
REPORT=()
FAILED=0
report() {
  REPORT+=("$1|${2:--}|${3:--}|${4:--}|$5|${6:-}")
  case "$1" in
    CREATED) log "   created" ;;
    FAILED) log "   FAILED: ${6:-}" ;;
    PLANNED) ;;
    *) log "-- [${2:--}] ${3:--}: skipped, $1${6:+ ($6)}" ;;
  esac
}

# ---------------------------------------------------------------- jq programs

# Record shape: {name, type, fields: [{key, value, file}], binary: [keys]}

# jq programs use $vars on purpose, so no shell expansion here.
# shellcheck disable=SC2016

# Kubernetes Secret document -> record. stringData wins over data.
# data values are base64 decoded with @base64d.
SECRET_TO_RECORD='
  (.data // {}) as $d | (.stringData // {}) as $s
  | {
      name: (.metadata.name // ""),
      type: (.type // "Opaque"),
      binary: [$d | to_entries[]
        | select((.value | tostring | gsub("\\s"; "")) as $v | ($v | @base64d | @base64) != $v)
        | .key],
      fields: (
        [$d | to_entries[] | select(.key | in($s) | not)
          | {key, value: (.value | tostring | @base64d), file: false}]
        + [$s | to_entries[] | {key, value: (.value | tostring), file: false}]
      )
    }
'

# Shared jq definitions: value tests and category rules. Input: record.
# shellcheck disable=SC2016
JQ_DEFS='
  def multiline: rtrimstr("\n") | contains("\n");
  def is_cert: contains("-----BEGIN CERTIFICATE");
  def is_pgp: test("-----BEGIN PGP (PRIVATE|PUBLIC) KEY BLOCK");
  # SSH-importable private keys only: the PEM block must start the value.
  # PGP blocks and JSON documents holding a "private_key" do not match.
  def is_privkey: test("^\\s*-----BEGIN ((OPENSSH|RSA|EC|DSA|ENCRYPTED) )?PRIVATE KEY-----");
  def is_json: try (fromjson | type == "object") catch false;
  def filelike: .file or (.value | multiline) or (.value | is_json);
  def pick(re): [.fields[] | select(.key | ascii_downcase | test(re))][0];

  def category:
    [.fields[].value] as $vals
    | [.fields[].key | ascii_downcase] as $keys
    | if .type == "kubernetes.io/tls" or any($vals[]; is_cert) or any($vals[]; is_pgp) then "DOCUMENT"
      elif .type == "kubernetes.io/ssh-auth" or any($vals[]; is_privkey) then "SSH_KEY"
      elif any(.fields[]; .file) or any($vals[]; multiline) or any($vals[]; is_json)
           or (.type | test("dockerconfigjson|dockercfg")) then "SECURE_NOTE"
      elif .type == "kubernetes.io/basic-auth"
           or (any($keys[]; test("^(user|username|login)$"))
               and any($keys[]; test("^(pass|password|passwd)$"))) then "LOGIN"
      elif any($keys[]; test("token|api[_-]?key")) then "API_CREDENTIAL"
      else "PASSWORD" end;
'

# Record -> category name.
CATEGORY="$JQ_DEFS category"

# Record -> array of records. A Secure Note secret with several files
# becomes one record per file ("<name>-<key>"), plus one record named
# "<name>" with the remaining non-file keys, if any.
# shellcheck disable=SC2016
SPLIT="$JQ_DEFS"'
  . as $r
  | [.fields[] | select(filelike)] as $files
  | if category == "SECURE_NOTE" and ($files | length) > 1 and ((.binary // []) | length) == 0 then
      [$files[] | {name: "\($r.name)-\(.key)", type: $r.type, binary: [], fields: [. + {file: true}]}]
      + ([.fields[] | select(filelike | not)] as $kv
         | if ($kv | length) > 0 then [{name: $r.name, type: $r.type, binary: [], fields: $kv}] else [] end)
    else [.] end
'

# Field mapping per category. Input: record.
# Args: $source, $title, $ssh ({public, fingerprint, key_type}; SSH_KEY only).
# shellcheck disable=SC2016
BUILD="$JQ_DEFS"'
  def concealed: {type: "CONCEALED", label: .key, value: .value};
  def src: {type: "STRING", label: "source", value: $source};
  # "ssh-rsa AAAA... comment" -> ["ssh-rsa", "AAAA..."]
  def keypart: rtrimstr("\n") | split(" ")[0:2];

  # $b: [{key, id, type, label, purpose?}] built-in slots.
  # $more: extra fields appended as they are.
  def finish($cat; $b; $more):
    ($b | map(select(.key != null))) as $b
    | [$b[].key] as $used
    | {
        category: $cat,
        map: ([$b[] | "\(.key)->\(.id)"]
              + [.fields[] | select(.key | IN($used[]) | not) | "\(.key)->concealed"]
              + [$more[] | "+\(.label)"]),
        template: {
          title: $title,
          category: $cat,
          fields: (
            [$b[] as $s | .fields[] | select(.key == $s.key)
              | {id: $s.id, type: $s.type, label: $s.label, value: .value}
                + (if $s.purpose then {purpose: $s.purpose} else {} end)]
            + [.fields[] | select(.key | IN($used[]) | not) | concealed]
            + $more
            + [src]
          )
        }
      };
  def finish($cat; $b): finish($cat; $b; []);

  category as $cat
  | if $cat == "DOCUMENT" then
      (pick("\\.crt$") // [.fields[] | select(.value | is_cert)][0]
        // [.fields[] | select(.value | is_pgp)][0]) as $main
      | [.fields[] | select(.key != $main.key)
          | select(.file or (.value | multiline) or (.value | is_privkey) or (.value | is_pgp))] as $att
      | [$att[].key] as $attk
      | {
          category: $cat,
          main: $main.key,
          attach: $attk,
          map: (["\($main.key)->document"] + [$attk[] | "\(.)->file"]
                + [.fields[] | select(.key != $main.key and (.key | IN($attk[]) | not))
                   | "\(.key)->concealed"]),
          extra: ([.fields[] | select(.key != $main.key and (.key | IN($attk[]) | not)) | concealed]
                  + [src])
        }
    elif $cat == "SSH_KEY" then
      # The CLI cannot import SSH keys natively, so the private key is a
      # concealed field and the derived values come from ssh-keygen ($ssh).
      # A public key field equal to the derived one is dropped as duplicate.
      ([.fields[] | select(.value | is_privkey)][0] // pick("private") // .fields[0]) as $k
      | [.fields[] | select(.key != $k.key and (.value | keypart) == ($ssh.public | keypart)) | .key] as $dup
      | [.fields[] | select(.key != $k.key and (.key | IN($dup[]) | not))] as $rest
      | {
          category: $cat,
          map: (["\($k.key)->private key", "+public key", "+fingerprint", "+key type"]
                + [$dup[] | "\(.)->dropped (same as public key)"]
                + [$rest[] | "\(.key)->concealed"]),
          template: {
            title: $title,
            category: $cat,
            fields: (
              [{type: "CONCEALED", label: "private key", value: $k.value},
               {type: "STRING", label: "public key", value: $ssh.public},
               {type: "STRING", label: "fingerprint", value: $ssh.fingerprint},
               {type: "STRING", label: "key type", value: $ssh.key_type}]
              + [$rest[] | concealed]
              + [src]
            )
          }
        }
    elif $cat == "SECURE_NOTE" then
      ([.fields[] | select(filelike)][0] // .fields[0]) as $k
      | finish($cat;
          [{key: $k.key, id: "notesPlain", type: "STRING", label: "notesPlain", purpose: "NOTES"}];
          [{type: "STRING", label: "file name", value: $k.key}])
    elif $cat == "LOGIN" then
      finish($cat; [
        {key: pick("^(user|username|login)$").key, id: "username", type: "STRING", label: "username", purpose: "USERNAME"},
        {key: pick("^(pass|password|passwd)$").key, id: "password", type: "CONCEALED", label: "password", purpose: "PASSWORD"}
      ])
    elif $cat == "API_CREDENTIAL" then
      finish($cat; [{key: pick("token|api[_-]?key").key, id: "credential", type: "CONCEALED", label: "credential"}])
    else
      ((pick("pass|secret|key") // .fields[0]).key) as $k
      | finish($cat; [{key: $k, id: "password", type: "CONCEALED", label: "password", purpose: "PASSWORD"}])
    end
'

# ---------------------------------------------------------------- helpers

# Path relative to ROOT, for reporting.
rel() { local p="$1"; p="${p#"$ROOT"/}"; printf '%s' "$p"; }

# Item title: source path relative to ROOT, without "overlays/<env>/" and
# ".yaml"/".yml", "/" replaced by "_", then "_<name>".
# "file.yaml#gen" uses the file part.
#   app/overlays/prod/secret.yaml, creds -> app_secret_creds
item_title() {
  local p="${1%%#*}"
  if [[ "$p" =~ ^(.*/)?overlays/[^/]+/(.*)$ ]]; then
    p="${BASH_REMATCH[1]}${BASH_REMATCH[2]}"
  fi
  p="${p%.yaml}"
  p="${p%.yml}"
  printf '%s' "${p//\//_}_$2"
}

# Env from ".../overlays/<env>/..." in the absolute path. Empty if none.
env_of() {
  if [[ "/$1" =~ /overlays/([^/]+)/ ]]; then printf '%s' "${BASH_REMATCH[1]}"; fi
}

is_known_env() {
  local e
  for e in "${ENVS[@]}"; do [[ "$e" == "$1" ]] && return 0; done
  return 1
}

# Escape a field name for an op assignment statement.
op_escape() {
  local k="$1"
  k="${k//\\/\\\\}"
  k="${k//./\\.}"
  k="${k//=/\\=}"
  printf '%s' "$k"
}

# Create a Document item: main file, then one edit for files and fields.
# Returns 1 if nothing was created, 2 if the item exists but is incomplete.
# Sets DOC_STEP to the step that failed.
#
# op ignores fields and drops attachments when a Document is edited from
# JSON, so the edit uses assignment statements:
#   <key>[file]=<temp path>      attached files
#   <label>[password]=<value>    concealed fields
#   <label>[text]=<value>        text fields
# Field values are therefore on op's command line for this one call; they
# are visible to local processes while it runs. --debug redacts them.
# The saved item returned by op is checked for every field and file.
DOC_STEP=""
create_document() {
  local rec="$1" plan="$2" name="$3" vault="$4"
  local main id key dir item missing i=0
  local -a keys assigns
  main=$(printf '%s' "$plan" | jq -r '.main')

  DOC_STEP="upload $main"
  log "   uploading $main"
  id=$(printf '%s' "$rec" | jq -j --arg k "$main" '.fields[] | select(.key == $k) | .value' |
    run_op document create - --file-name "$main" --title "$name" --vault "$vault" \
      --format json | jq -r '.uuid // .id') || return 1
  [[ -n "$id" && "$id" != "null" ]] || return 1
  debug "  document id: $id"

  # Attachments: one temp dir per file, named after the key, so 1Password
  # shows the original file name. Removed right after the edit.
  mapfile -t keys < <(printf '%s' "$plan" | jq -r '.attach[]')
  for key in "${keys[@]}"; do
    i=$((i + 1))
    dir="$TMP/att.$i"
    mkdir -m 700 "$dir"
    printf '%s' "$rec" | jq -j --arg k "$key" '.fields[] | select(.key == $k) | .value' >"$dir/$key"
    assigns+=("$(op_escape "$key")[file]=$dir/$key")
  done

  # Fields: NUL separated, so multi-line values stay intact.
  local a
  while IFS= read -r -d '' a; do
    assigns+=("$a")
  done < <(printf '%s' "$plan" | jq -j '
    def esc: gsub("\\\\"; "\\\\") | gsub("\\."; "\\.") | gsub("="; "\\=");
    .extra[]
    | "\(.label | esc)[\(if .type == "CONCEALED" then "password" else "text" end)]=\(.value)\u0000"')

  DOC_STEP="add files and fields"
  log "   adding files: ${keys[*]:-none}; fields: $(printf '%s' "$plan" | jq -r '[.extra[].label] | join(", ")')"
  item=$(run_op item edit "$id" --vault "$vault" --format json "${assigns[@]}" </dev/null) || {
    rm -rf "$TMP"/att.*
    return 2
  }
  rm -rf "$TMP"/att.*
  debug "  saved item: $(printf '%s' "$item" | jq -c "$REDACT")"

  missing=$(
    {
      printf '%s\n' "$item"
      printf '%s' "$plan" | jq -c '{extra, attach}'
    } | jq -rs '
      ([.[1].extra[].label] - [.[0].fields[]?.label])
      + ([.[1].attach[]] - [.[0].files[]?.name] | map("file " + .))
      | join(", ")'
  )
  if [[ -n "$missing" ]]; then
    printf 'op item edit: exited 0 but did not keep: %s\n' "$missing" >>"$TMP/errors"
    return 2
  fi
}

# Public key, fingerprint and key type of a private key, as JSON.
# The key sits in a 600 temp file only while ssh-keygen reads it.
ssh_info() {
  local rec="$1" key="$TMP/sshkey" pub line bits fp type ktype rc=0
  (umask 077 && printf '%s' "$rec" |
    jq -j '[.fields[] | select(.value | test("^\\s*-----BEGIN ((OPENSSH|RSA|EC|DSA|ENCRYPTED) )?PRIVATE KEY-----"))][0].value // ""' >"$key")
  # ssh-keygen wants a trailing newline after the PEM block.
  [[ -s "$key" ]] && printf '\n' >>"$key"
  pub=$(ssh-keygen -y -P '' -f "$key" </dev/null 2>/dev/null) || rc=1
  line=$(ssh-keygen -l -E sha256 -f "$key" </dev/null 2>/dev/null) || rc=1
  rm -f "$key"
  ((rc == 0)) || return 1
  # "2048 SHA256:abc... comment (RSA)"
  bits="${line%% *}"
  fp=$(awk '{print $2}' <<<"$line")
  type="${line##*(}"
  type="${type%)}"
  case "$type" in
    ED25519) ktype="Ed25519" ;;
    *) ktype="$type, $bits-bit" ;;
  esac
  jq -nc --arg p "$pub" --arg f "$fp" --arg t "$ktype" '{public: $p, fingerprint: $f, key_type: $t}'
}

# Split multi-file secrets, then handle each resulting record.
process_record() {
  local rec="$1" source="$2" envname="$3" one n
  n=$(printf '%s' "$rec" | jq "$SPLIT | length")
  if ((n > 1)); then
    log "-- [${envname:--}] $(printf '%s' "$rec" | jq -r '.name'): several files, split into $n items"
  fi
  while IFS= read -r one; do
    process_one "$one" "$source" "$envname"
  done < <(printf '%s' "$rec" | jq -c "$SPLIT | .[]")
}

# Classify, check for an existing item, then create or print.
process_one() {
  local rec="$1" source="$2" envname="$3"
  local name nfields binary vault plan cat map ssh rc

  # Source files holding data, for the reconciliation line.
  nfields=$(printf '%s' "$rec" | jq '.fields | length')
  if [[ "$nfields" -gt 0 ]]; then printf '%s\n' "$CUR_FILES" >>"$TMP/srcfiles"; fi

  name=$(printf '%s' "$rec" | jq -r '.name')
  if [[ -z "$name" ]]; then
    report NO_NAME "$envname" - - "$source" "missing metadata.name"
    return
  fi
  name=$(item_title "$source" "$name")
  # No env or unknown env: default vault.
  if [[ -z "$envname" ]] || ! is_known_env "$envname"; then
    envname=default
  fi
  if [[ "$nfields" -eq 0 ]]; then
    report EMPTY "$envname" "$name" - "$source" "no data"
    return
  fi
  binary=$(printf '%s' "$rec" | jq -r '(.binary // []) | join(",")')
  if [[ -n "$binary" ]]; then
    report BINARY "$envname" "$name" - "$source" "non-text keys: $binary"
    return
  fi

  vault="${VAULT[$envname]}"
  cat=$(printf '%s' "$rec" | jq -r "$CATEGORY")

  if grep -Fxq -- "$name" "$TMP/titles.$envname"; then
    report EXISTS "$envname" "$name" "$cat" "$source" "already in vault '$vault'"
    return
  fi

  ssh='{}'
  if [[ "$cat" == "SSH_KEY" ]]; then
    if ((!IMPORT_SSH)); then
      report IMPORT_MANUALLY "$envname" "$name" "$cat" "$source" \
        "op CLI cannot import SSH keys: use the desktop app, or --import-ssh-key"
      return
    fi
    if ! ssh=$(ssh_info "$rec"); then
      report FAILED "$envname" "$name" "$cat" "$source" "ssh-keygen cannot read the private key (passphrase?)"
      FAILED=1
      return
    fi
  fi

  plan=$(printf '%s' "$rec" |
    jq -c --arg source "$source" --arg title "$name" --argjson ssh "$ssh" "$BUILD")
  map=$(printf '%s' "$plan" | jq -r '.map | join(", ")')
  # Same title later in this run counts as existing.
  printf '%s\n' "$name" >>"$TMP/titles.$envname"

  if ((DRY_RUN)); then
    log "[dry-run] [$envname] $name: $cat in vault '$vault', fields: $map"
    report PLANNED "$envname" "$name" "$cat" "$source"
    return
  fi

  log "-> [$envname] $name: creating $cat in vault '$vault' ($source)"
  debug "  fields: $map"
  rc=0
  : >"$TMP/errors"
  if [[ "$cat" == "DOCUMENT" ]]; then
    create_document "$rec" "$plan" "$name" "$vault" || rc=$?
  else
    printf '%s' "$plan" | jq -c '.template' |
      run_op item create --vault "$vault" --title "$name" - >/dev/null || rc=1
  fi
  case "$rc" in
    0) report CREATED "$envname" "$name" "$cat" "$source" ;;
    2)
      report FAILED "$envname" "$name" "$cat" "$source" \
        "item created but incomplete, step '$DOC_STEP' failed: $(last_error)"
      FAILED=1
      ;;
    *)
      report FAILED "$envname" "$name" "$cat" "$source" "not created: $(last_error)"
      FAILED=1
      ;;
  esac
}

# All kind: Secret documents in one YAML file.
scan_secrets() {
  local f="$1" source envname docs rec
  source=$(rel "$f")
  envname=$(env_of "$f")
  if ! docs=$(yq -o=json -I=0 'select(.kind == "Secret")' "$f" 2>/dev/null); then
    report PARSE_ERROR - - - "$source" "yq could not parse"
    return
  fi
  CUR_FILES="$source"
  while IFS= read -r doc; do
    [[ -n "$doc" && "$doc" != "null" ]] || continue
    rec=$(printf '%s' "$doc" | jq -c "$SECRET_TO_RECORD")
    process_record "$rec" "$source" "$envname"
  done <<<"$docs"
}

# All secretGenerator entries in one kustomization file.
scan_generators() {
  local f="$1" dir source envname entries entry name kind ref path key missing rec
  dir=$(dirname "$f")
  source=$(rel "$f")
  envname=$(env_of "$f")
  entries=$(yq -o=json -I=0 '.secretGenerator[]?' "$f" 2>/dev/null) || return 0
  while IFS= read -r entry; do
    [[ -n "$entry" && "$entry" != "null" ]] || continue
    name=$(printf '%s' "$entry" | jq -r '.name // ""')

    # Referenced files: "F\t<key=path|path>" or "E\t<path>".
    # CUR_FILES: the files masked by anonymise-secrets for this entry.
    missing=""
    CUR_FILES=""
    if printf '%s' "$entry" | jq -e '(.literals // []) | length > 0' >/dev/null; then
      CUR_FILES="$source"$'\n'
    fi
    while IFS=$'\t' read -r kind ref; do
      [[ -n "$kind" ]] || continue
      [[ -f "$dir/${ref#*=}" ]] || missing+="${ref#*=} "
      CUR_FILES+="$(rel "$dir/${ref#*=}")"$'\n'
    done < <(printf '%s' "$entry" | jq -r '
      (.files[]? | "F\t" + .), (.envs[]? | "E\t" + .), (select(.env) | "E\t" + .env)')
    if [[ -n "$missing" ]]; then
      report MISSING_FILE "${envname:--}" "$name" - "$source#$name" "missing: ${missing% }"
      continue
    fi

    rec=$(
      {
        printf '%s' "$entry" | jq -c '
          .literals[]? | capture("^(?<key>[^=]+)=(?<value>.*)$") | . + {file: false}'
        while IFS=$'\t' read -r kind ref; do
          [[ -n "$kind" ]] || continue
          path="$dir/${ref#*=}"
          if [[ "$kind" == F ]]; then
            if [[ "$ref" == *=* ]]; then key="${ref%%=*}"; else key=$(basename "$ref"); fi
            jq -Rsc --arg k "$key" '{key: $k, value: ., file: true}' <"$path"
          else
            jq -Rnc '
              inputs | select(test("^\\s*(#|$)") | not)
              | capture("^(?<key>[^=]+)=(?<value>.*)$") | . + {file: false}' <"$path"
          fi
        done < <(printf '%s' "$entry" | jq -r '
          (.files[]? | "F\t" + .), (.envs[]? | "E\t" + .), (select(.env) | "E\t" + .env)')
      } | jq -sc --arg n "$name" --arg t "$(printf '%s' "$entry" | jq -r '.type // "Opaque"')" \
        '{name: $n, type: $t, binary: [], fields: .}'
    )
    process_record "$rec" "$source#$name" "$envname"
  done <<<"$entries"
}

# ---------------------------------------------------------------- main

log "Scanning $ROOT$( ((DRY_RUN)) && echo ' (dry-run, nothing is written)')"
: >"$TMP/srcfiles"
CUR_FILES=""
# Files with neither a Secret nor a secretGenerator are skipped before yq,
# so they never show up as PARSE_ERROR (e.g. JSON patches).
SECRET_HINT='kind.{0,3}:[[:space:]]*.?Secret([^A-Za-z0-9]|$)|secretGenerator'
while IFS= read -r f; do
  debug "file $(rel "$f")"
  grep -Eq "$SECRET_HINT" "$f" || continue
  scan_secrets "$f"
  case "$(basename "$f")" in
    kustomization.yaml | kustomization.yml | Kustomization) scan_generators "$f" ;;
  esac
done < <(find "$ROOT" -type d -name .git -prune -o -type f \
  \( -name '*.yaml' -o -name '*.yml' -o -name Kustomization \) -print | LC_ALL=C sort)

echo
if ((${#REPORT[@]})); then
  echo "Totals: $(printf '%s\n' "${REPORT[@]}" | cut -d'|' -f1 | sort | uniq -c |
    awk '{printf "%s%s=%s", (NR > 1 ? ", " : ""), $2, $1}')"
  # Same unit as "files=" of anonymise-secrets.sh: files holding secret data.
  echo "Reconciliation: source files=$(sort -u "$TMP/srcfiles" | awk 'NF{n++} END{print n+0}')," \
    "items=$(printf '%s\n' "${REPORT[@]}" |
      awk -F'|' '$1 != "EMPTY" && $1 != "PARSE_ERROR"{n++} END{print n+0}')" \
    "(EMPTY and PARSE_ERROR rows not counted)"
  echo
fi
{
  echo "STATUS|ENV|NAME|CATEGORY|SOURCE|NOTE"
  printf '%s\n' "${REPORT[@]}"
} | column -t -s '|'

((FAILED == 0)) || log "Some items failed. Rerun with --debug for op calls and errors."

exit "$FAILED"
