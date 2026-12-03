#!/usr/bin/env bash
# Anonymise Kubernetes Secrets in YAML files, in place.
#
# Handles:
#   - documents with kind: Secret      -> every .data / .stringData value becomes "xxx"
#   - kustomize secretGenerator entries:
#       literals: "KEY=value" becomes "KEY=xxx"
#       files:    referenced file content becomes "xxx" (any format)
#       envs:     referenced env file lines "KEY=value" become "KEY=xxx"
# Multi-document files are supported; other documents are left untouched.
# Files with nothing to anonymise are not rewritten.
#
# Usage: ./anonymise-secrets.sh [--dry-run] [DIR]   (default DIR: current directory)
#   --dry-run   list files that would be anonymised, change nothing
# Requires: mikefarah yq v4

set -euo pipefail

DRY_RUN=0
ROOT="."
for arg in "$@"; do
  case "$arg" in
    --dry-run) DRY_RUN=1 ;;
    -h | --help)
      echo "usage: $0 [--dry-run] [DIR]"
      exit 0
      ;;
    -*)
      echo "error: unknown option '$arg'" >&2
      exit 1
      ;;
    *) ROOT="$arg" ;;
  esac
done
MASK="xxx"
VERB="anonymised"
[[ $DRY_RUN -eq 1 ]] && VERB="would anonymise"

if ! command -v yq >/dev/null 2>&1; then
  echo "error: yq (mikefarah v4) not found in PATH" >&2
  exit 1
fi
if ! yq --version 2>&1 | grep -q 'mikefarah'; then
  echo "error: yq must be mikefarah/yq v4" >&2
  exit 1
fi
if [[ ! -d "$ROOT" ]]; then
  echo "error: '$ROOT' is not a directory" >&2
  exit 1
fi

# Returns "true" for any document that still holds a non-masked value.
MATCH='
  (.kind == "Secret"
    and ([(.data // {})[], (.stringData // {})[]] | map(select(. != strenv(MASK))) | length > 0))
  or ([.secretGenerator[]?.literals[]?] | map(select(. != "*=" + strenv(MASK))) | length > 0)
'

# Guarded with has() so no missing keys get created.
UPDATE='
  with(select(.kind == "Secret" and has("data")); .data[] = strenv(MASK) | .data[] style="")
  | with(select(.kind == "Secret" and has("stringData")); .stringData[] = strenv(MASK) | .stringData[] style="")
  | with(select(has("secretGenerator")) | .secretGenerator[] | select(has("literals"));
      .literals[] |= sub("=.*$"; "=" + strenv(MASK)))
'

# Lists external files referenced by secretGenerator, one per line:
#   "F <path>" for files: entries ("key=path" or "path")
#   "E <path>" for envs: entries and the deprecated env: field
REFS='
  (.secretGenerator[]?.files[]? | "F " + sub("^[^=]*="; "")),
  (.secretGenerator[]?.envs[]? | "E " + .),
  (.secretGenerator[]? | select(has("env")) | "E " + .env)
'

export MASK
changed=0
failed=0

# Overwrite only when content differs, keeping file permissions.
# In dry-run mode only reports whether it would change.
replace_if_changed() {
  local target="$1" tmp="$2"
  if cmp -s "$tmp" "$target"; then
    rm -f "$tmp"
    return 1
  fi
  [[ $DRY_RUN -eq 1 ]] || cat "$tmp" >"$target"
  rm -f "$tmp"
}

# files: whole content becomes MASK.
mask_whole_file() {
  local f="$1" tmp
  tmp=$(mktemp)
  printf '%s\n' "$MASK" >"$tmp"
  replace_if_changed "$f" "$tmp"
}

# envs: KEY=value -> KEY=MASK. Comments, blank lines and bare KEY lines are kept.
mask_env_file() {
  local f="$1" tmp
  tmp=$(mktemp)
  sed -E "s/^([[:space:]]*(export[[:space:]]+)?[A-Za-z_][A-Za-z0-9_.-]*[[:space:]]*=).*/\1${MASK}/" "$f" >"$tmp"
  replace_if_changed "$f" "$tmp"
}

process_refs() {
  local kfile="$1" kdir kind path target
  kdir=$(dirname "$kfile")
  while IFS=' ' read -r kind path; do
    [[ -z "$path" ]] && continue
    if [[ "$path" == /* ]]; then target="$path"; else target="$kdir/$path"; fi
    if [[ ! -f "$target" ]]; then
      echo "skip (missing file): $target, referenced by $kfile" >&2
      failed=$((failed + 1))
      continue
    fi
    if [[ "$kind" == "F" ]]; then
      mask_whole_file "$target" || continue
    else
      mask_env_file "$target" || continue
    fi
    echo "$VERB: $target"
    changed=$((changed + 1))
  done < <(yq eval "$REFS" "$kfile" 2>/dev/null)
}

while IFS= read -r -d '' file; do
  if ! result=$(yq eval "$MATCH" "$file" 2>/dev/null); then
    echo "skip (parse error): $file" >&2
    failed=$((failed + 1))
    continue
  fi

  if grep -qx 'true' <<<"$result"; then
    [[ $DRY_RUN -eq 1 ]] || yq eval -i "$UPDATE" "$file"
    echo "$VERB: $file"
    changed=$((changed + 1))
  fi

  process_refs "$file"
done < <(find "$ROOT" -type f \( -name '*.yaml' -o -name '*.yml' \) -print0)

if [[ $DRY_RUN -eq 1 ]]; then summary="would be anonymised"; else summary="anonymised"; fi
echo "done: $changed file(s) $summary, $failed skipped"
