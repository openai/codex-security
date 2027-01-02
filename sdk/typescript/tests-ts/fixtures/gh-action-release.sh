# Fake only the gh release boundary. A directory holds the tag's assets.
gh() {
  local verb="$2" tag="$3" dir="$RELEASE_STORE/$3"
  local repo='' notes='' destination='' pattern='' verify=false latest=true draft=true
  local -a assets=()
  [[ "$1" == release ]] || return 90
  shift 3
  while (($#)); do
    case "$1" in
      --repo) repo="$2"; shift ;;
      --notes-file) notes="$2"; shift ;;
      --pattern) pattern="$2"; shift ;;
      --dir) destination="$2"; shift ;;
      --title) shift ;;
      --json) [[ "$2" == *assets* && "$2" == *isDraft* && "$2" == *isPrerelease* ]] || return 90; shift ;;
      --verify-tag) verify=true ;;
      --latest=false) latest=false ;;
      --draft=false) draft=false ;;
      --*) return 90 ;;
      *) assets+=("$1") ;;
    esac
    shift
  done
  [[ "$repo" == example/security-tool && "$GH_TOKEN" == fixture-token ]] || return 90
  case "$verb" in
    view)
      [[ -d "$dir" ]] || return 1
      [[ -f "$dir/published" ]] && draft=false
      local prerelease=false
      [[ -f "$dir/prerelease" ]] && prerelease=true
      ls "$dir/assets" | jq -Rn --argjson draft "$draft" --argjson prerelease "$prerelease" \
        '{isDraft: $draft, isPrerelease: $prerelease, assets: [inputs | {name: .}]}'
      return ;;
    download) cp "$dir/assets/$pattern" "$destination"; return ;;
  esac
  echo "$verb" >> "$RELEASE_STORE/writes"
  case "$verb" in
    create)
      [[ "$verify" == true && ! -e "$dir" ]] || return 90
      git ls-remote --exit-code origin "refs/tags/$tag" >/dev/null || return 90
      [[ "${INTERRUPT:-}" != create ]] || return 42
      mkdir -p "$dir/assets"
      cp "$notes" "$dir/notes"
      cp "${assets[@]}" "$dir/assets"
      echo "$latest" > "$dir/published" ;;
    upload)
      [[ ! -f "$dir/published" && ! -f "$dir/assets/${assets[0]##*/}" ]] || return 90
      cp "${assets[@]}" "$dir/assets"
      [[ "${INTERRUPT:-}" != upload ]] || return 42 ;;
    edit)
      [[ "$draft" == false && ! -f "$dir/published" ]] || return 90
      echo "$latest" > "$dir/published" ;;
    *) return 90 ;;
  esac
}
