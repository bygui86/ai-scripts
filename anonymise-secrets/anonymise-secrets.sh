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
# Files with neither a Secret nor a secretGenerator are not parsed at all.
#
# Output, one line per file, on stdout:
#   <verb>: <file> <- <source>[, <source>...]
# where each source says which secret the file belongs to:
#   secret:<metadata.name>           a kind: Secret document in the file itself
#   generator:<kustomization>#<name> a secretGenerator entry; the path is
#                                    relative to DIR, like the SOURCE column of
#                                    secrets-to-1pass.sh
# Then a summary and a reconciliation line:
#   done: N file(s) ..., F skipped
#   reconcile: files=N secrets=S generators=G
# "files=N" is comparable with "source files=" of secrets-to-1pass.sh, run on
# the same DIR before anonymising.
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

# Cheap pre-check: files without these words cannot hold a Secret or a
# secretGenerator, so yq never sees them (no parse errors on e.g. JSON patches).
SECRET_HINT='kind.{0,3}:[[:space:]]*.?Secret([^A-Za-z0-9]|$)|secretGenerator'

# Returns "true" for any document that still holds a non-masked value.
MATCH='
  (.kind == "Secret"
    and ([(.data // {})[], (.stringData // {})[]] | map(select(. != strenv(MASK))) | length > 0))
  or ([.secretGenerator[]?.literals[]?] | map(select(test("=" + strenv(MASK) + "$") | not)) | length > 0)
'

# Names of the Secret documents and generator entries (with literals) that
# MATCH accepts. Evaluated before the update, while the values are still there.
SECRET_NAMES='
  select(.kind == "Secret"
    and ([(.data // {})[], (.stringData // {})[]] | map(select(. != strenv(MASK))) | length > 0))
  | .metadata.name // "?"
'
LITERAL_GENERATORS='
  .secretGenerator[]?
  | select([.literals[]?] | map(select(test("=" + strenv(MASK) + "$") | not)) | length > 0)
  | .name // "?"
'

# Guarded with has() so no missing keys get created.
UPDATE='
  with(select(.kind == "Secret" and has("data")); .data[] = strenv(MASK) | .data[] style="")
  | with(select(.kind == "Secret" and has("stringData")); .stringData[] = strenv(MASK) | .stringData[] style="")
  | with(select(has("secretGenerator")) | .secretGenerator[] | select(has("literals"));
      .literals[] |= sub("=.*$"; "=" + strenv(MASK)))
'

# Lists external files referenced by secretGenerator, one per line:
#   "F <generator> <path>" for files: entries ("key=path" or "path")
#   "E <generator> <path>" for envs: entries and the deprecated env: field
REFS='
  (.secretGenerator[]? | (.name // "?") as $n | .files[]? | "F " + $n + " " + sub("^[^=]*="; "")),
  (.secretGenerator[]? | (.name // "?") as $n | .envs[]? | "E " + $n + " " + .),
  (.secretGenerator[]? | select(has("env")) | "E " + (.name // "?") + " " + .env)
'

export MASK
changed=0
failed=0
secrets=0

TMP=$(mktemp -d)
trap 'rm -rf "$TMP"' EXIT
PROV="$TMP/prov"   # <file> TAB <source>, one line per file and source
SEEN="$TMP/seen"   # referenced files already handled in this run
GENS="$TMP/gens"   # <kustomization>#<name> of every generator that masked something
: >"$PROV"
: >"$SEEN"
: >"$GENS"

# Path relative to DIR, like the SOURCE column of secrets-to-1pass.sh.
rel() {
  local p="${1#"${ROOT%/}"/}"
  printf '%s' "${p#./}"
}

# Remember that FILE is (or would be) anonymised because of SOURCE.
note() { printf '%s\t%s\n' "$1" "$2" >>"$PROV"; }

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
  local kfile="$1" kdir ksrc kind gname path target gen
  kdir=$(dirname "$kfile")
  ksrc=$(rel "$kfile")
  while IFS=' ' read -r kind gname path; do
    [[ -z "$path" ]] && continue
    if [[ "$path" == /* ]]; then target="$path"; else target="$kdir/$path"; fi
    if [[ ! -f "$target" ]]; then
      echo "skip (missing file): $target, referenced by $kfile" >&2
      failed=$((failed + 1))
      continue
    fi
    gen="$ksrc#$gname"
    # A file referenced twice is masked, counted and listed once.
    if grep -Fxq -- "$target" "$SEEN"; then
      note "$target" "generator:$gen"
      printf '%s\n' "$gen" >>"$GENS"
      continue
    fi
    if [[ "$kind" == "F" ]]; then
      mask_whole_file "$target" || continue
    else
      mask_env_file "$target" || continue
    fi
    printf '%s\n' "$target" >>"$SEEN"
    note "$target" "generator:$gen"
    printf '%s\n' "$gen" >>"$GENS"
    changed=$((changed + 1))
  done < <(yq eval "$REFS" "$kfile" 2>/dev/null)
}

while IFS= read -r -d '' file; do
  grep -Eq "$SECRET_HINT" "$file" || continue

  if ! result=$(yq eval "$MATCH" "$file" 2>/dev/null); then
    echo "skip (parse error): $file" >&2
    failed=$((failed + 1))
    continue
  fi

  if grep -qx 'true' <<<"$result"; then
    src=$(rel "$file")
    names=$(yq eval "$SECRET_NAMES" "$file" 2>/dev/null || true)
    gens=$(yq eval "$LITERAL_GENERATORS" "$file" 2>/dev/null || true)
    [[ $DRY_RUN -eq 1 ]] || yq eval -i "$UPDATE" "$file"
    while IFS= read -r n; do
      [[ -n "$n" ]] || continue
      note "$file" "secret:$n"
      secrets=$((secrets + 1))
    done <<<"$names"
    while IFS= read -r n; do
      [[ -n "$n" ]] || continue
      note "$file" "generator:$src#$n"
      printf '%s\n' "$src#$n" >>"$GENS"
    done <<<"$gens"
    changed=$((changed + 1))
  fi

  process_refs "$file"
done < <(find "$ROOT" -type f \( -name '*.yaml' -o -name '*.yml' \) -print0)

# One line per file, in order of first appearance, sources joined.
awk -F'\t' -v verb="$VERB" '
  { if ($1 in srcs) srcs[$1] = srcs[$1] ", " $2; else { srcs[$1] = $2; order[++n] = $1 } }
  END { for (i = 1; i <= n; i++) print verb ": " order[i] " <- " srcs[order[i]] }
' "$PROV"

if [[ $DRY_RUN -eq 1 ]]; then summary="would be anonymised"; else summary="anonymised"; fi
echo "done: $changed file(s) $summary, $failed skipped"
echo "reconcile: files=$changed secrets=$secrets generators=$(sort -u "$GENS" | awk 'NF{n++} END{print n+0}')"
