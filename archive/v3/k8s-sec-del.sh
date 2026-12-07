#!/usr/bin/env bash
# Delete Kubernetes Secrets from YAML files, in place, and fix kustomizations.
#
# Handles:
#   - documents with kind: Secret       -> document removed; a file left with no
#                                          document is deleted
#   - kustomize secretGenerator         -> key removed; the files referenced by
#                                          its files: and envs: entries are deleted
#   - kustomization.yaml resources, bases, patchesStrategicMerge, patches[].path,
#     patchesJson6902[].path            -> entries pointing at a deleted file are
#                                          removed
# Multi-document files are supported; other documents are left untouched.
# Files with neither a Secret nor a secretGenerator are not parsed at all.
#
# Output, one line per action, on stdout:
#   <verb> document: <file> <- secret:<metadata.name>
#   <verb> file: <file> <- secret:<name> | generator:<kustomization>#<name>
#   <verb> generator: <kustomization>#<name>
#   <verb> entry: <kustomization> <- <path>
# Then a summary and a reconciliation line:
#   done: ...
#   reconcile: secrets=S generators=G files=F entries=E
# Paths are relative to DIR, like the SOURCE column of secrets-to-1pass.sh.
#
# Usage: ./delete-secrets.sh [--dry-run] [DIR]   (default DIR: current directory)
#   --dry-run   list what would be deleted, change nothing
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
VERB="deleted"
[[ $DRY_RUN -eq 1 ]] && VERB="would delete"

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

# Names of the Secret documents, one per line.
SECRET_NAMES='select(.kind == "Secret") | .metadata.name // "?"'

# Number of documents that are not Secrets (empty documents do not count).
KEPT_DOCS='[.] | map(select(. != null and .kind != "Secret")) | length'

# Names of the secretGenerator entries.
GENERATOR_NAMES='.secretGenerator[]? | .name // "?"'

# External files referenced by secretGenerator, one path per line, with the
# generator name: "<generator> <path>". files: entries are "key=path" or "path".
REFS='
  (.secretGenerator[]? | (.name // "?") as $n | .files[]? | $n + " " + sub("^[^=]*="; "")),
  (.secretGenerator[]? | (.name // "?") as $n | .envs[]? | $n + " " + .),
  (.secretGenerator[]? | select(has("env")) | (.name // "?") + " " + .env)
'

# Documents: drop Secrets. Keys: drop secretGenerator.
DROP_SECRETS='select(.kind != "Secret")'
DROP_GENERATOR='with(select(tag == "!!map" and has("secretGenerator")); del(.secretGenerator))'

# Kustomization entries that point at files (plain strings).
ENTRIES='
  (.resources[]?, .bases[]?, .patchesStrategicMerge[]?, .patches[]?.path, .patchesJson6902[]?.path)
  | select(tag == "!!str")
'
# Same locations, as a delete expression for one path in PATH_ENV.
DROP_ENTRY='
  del(.resources[]? | select(. == strenv(ENTRY)))
  | del(.bases[]? | select(. == strenv(ENTRY)))
  | del(.patchesStrategicMerge[]? | select(. == strenv(ENTRY)))
  | del(.patches[]? | select(.path == strenv(ENTRY)))
  | del(.patchesJson6902[]? | select(.path == strenv(ENTRY)))
'

secrets=0
generators=0
files=0
entries=0
failed=0

TMP=$(mktemp -d)
trap 'rm -rf "$TMP"' EXIT
GONE="$TMP/gone"   # absolute paths of deleted files
SEEN="$TMP/seen"   # referenced files already handled in this run
: >"$GONE"
: >"$SEEN"

# Path relative to DIR, like the SOURCE column of secrets-to-1pass.sh.
rel() {
  local p="${1#"${ROOT%/}"/}"
  printf '%s' "${p#./}"
}

# Absolute, symlink-free, ".."-free path. The directory must exist.
abspath() {
  local d
  d=$(cd "$(dirname "$1")" 2>/dev/null && pwd -P) || return 1
  printf '%s/%s' "$d" "$(basename "$1")"
}

# Delete FILE, remembering its absolute path.
delete_file() {
  local f="$1"
  printf '%s\n' "$(abspath "$f")" >>"$GONE"
  [[ $DRY_RUN -eq 1 ]] || rm -f "$f"
}

# Pass 1 helper: referenced files of a kustomization are deleted.
process_refs() {
  local kfile="$1" kdir ksrc gname path target
  kdir=$(dirname "$kfile")
  ksrc=$(rel "$kfile")
  while IFS=' ' read -r gname path; do
    [[ -z "$path" ]] && continue
    if [[ "$path" == /* ]]; then target="$path"; else target="$kdir/$path"; fi
    if [[ ! -f "$target" ]]; then
      echo "skip (missing file): $target, referenced by $kfile" >&2
      failed=$((failed + 1))
      continue
    fi
    # A file referenced twice is deleted and counted once.
    if grep -Fxq -- "$(abspath "$target")" "$SEEN"; then
      continue
    fi
    printf '%s\n' "$(abspath "$target")" >>"$SEEN"
    echo "$VERB file: $(rel "$target") <- generator:$ksrc#$gname"
    delete_file "$target"
    files=$((files + 1))
  done <"$2"
}

# Pass 1: Secret documents and secretGenerator keys.
while IFS= read -r -d '' file; do
  grep -Eq "$SECRET_HINT" "$file" || continue

  if ! names=$(yq eval "$SECRET_NAMES" "$file" 2>/dev/null) ||
    ! gens=$(yq eval "$GENERATOR_NAMES" "$file" 2>/dev/null) ||
    ! refs=$(yq eval "$REFS" "$file" 2>/dev/null) ||
    ! kept=$(yq eval-all "$KEPT_DOCS" "$file" 2>/dev/null); then
    echo "skip (parse error): $file" >&2
    failed=$((failed + 1))
    continue
  fi
  [[ -z "$names" && -z "$gens" ]] && continue

  src=$(rel "$file")
  n_secrets=$(awk 'NF{n++} END{print n+0}' <<<"$names")

  if [[ "$n_secrets" -gt 0 ]]; then
    if [[ "$kept" -eq 0 ]]; then
      while IFS= read -r n; do
        [[ -n "$n" ]] && echo "$VERB file: $src <- secret:$n"
      done <<<"$names"
      delete_file "$file"
      files=$((files + 1))
    else
      while IFS= read -r n; do
        [[ -n "$n" ]] && echo "$VERB document: $src <- secret:$n"
      done <<<"$names"
      [[ $DRY_RUN -eq 1 ]] || yq eval -i "$DROP_SECRETS" "$file"
    fi
    secrets=$((secrets + n_secrets))
  fi

  if [[ -n "$gens" ]]; then
    while IFS= read -r n; do
      [[ -n "$n" ]] && echo "$VERB generator: $src#$n"
      generators=$((generators + 1))
    done <<<"$gens"
    printf '%s\n' "$refs" >"$TMP/refs"
    process_refs "$file" "$TMP/refs"
    [[ $DRY_RUN -eq 1 || ! -f "$file" ]] || yq eval -i "$DROP_GENERATOR" "$file"
  fi
done < <(find "$ROOT" -type f \( -name '*.yaml' -o -name '*.yml' \) -print0)

# Pass 2: kustomization entries that pointed at a deleted file.
if [[ -s "$GONE" ]]; then
  while IFS= read -r -d '' kfile; do
    kdir=$(dirname "$kfile")
    list=$(yq eval "$ENTRIES" "$kfile" 2>/dev/null) || continue
    [[ -z "$list" ]] && continue
    while IFS= read -r entry; do
      [[ -z "$entry" ]] && continue
      # Only plain files can have been deleted; skip URLs.
      [[ "$entry" == *://* ]] && continue
      if [[ "$entry" == /* ]]; then target="$entry"; else target="$kdir/$entry"; fi
      abs=$(abspath "$target") || continue
      grep -Fxq -- "$abs" "$GONE" || continue
      echo "$VERB entry: $(rel "$kfile") <- $entry"
      if [[ $DRY_RUN -eq 0 ]]; then
        ENTRY="$entry" yq eval -i "$DROP_ENTRY" "$kfile"
      fi
      entries=$((entries + 1))
    done <<<"$list"
  done < <(find "$ROOT" -type f \( -name 'kustomization.yaml' -o -name 'kustomization.yml' -o -name 'Kustomization' \) -print0)
fi

if [[ $DRY_RUN -eq 1 ]]; then summary="would be deleted"; else summary="deleted"; fi
echo "done: $secrets secret(s), $generators generator(s), $files file(s), $entries entry(ies) $summary, $failed skipped"
echo "reconcile: secrets=$secrets generators=$generators files=$files entries=$entries"
