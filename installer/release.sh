#!/usr/bin/env bash
# Atomic link operations for versioned releases; root path is supplied by caller.
# The same functions are exercised in unprivileged integration tests.
release_link() {
  local root=$1 name=$2 target=$3 tmp
  [[ "$name" == current || "$name" == previous ]] || return 1
  [[ "$target" =~ ^releases/[a-zA-Z0-9._-]+$ && -d "$root/$target" ]] || return 1
  [[ ! -e "$root/$name" || -L "$root/$name" ]] || return 1
  tmp="$(mktemp -d "$root/.link.XXXXXXXX")" || return 1
  ln -s "$target" "$tmp/link" && mv -Tf "$tmp/link" "$root/$name" || { rm -rf -- "$tmp"; return 1; }
  rmdir "$tmp"
}
release_target() {
  local root=$1 name=$2 target
  [[ -L "$root/$name" ]] || return 1
  target="$(readlink "$root/$name")" || return 1
  [[ "$target" =~ ^releases/[a-zA-Z0-9._-]+$ && -d "$root/$target" ]] || return 1
  printf '%s\n' "$target"
}
# callback must restart managed services and validate health; restore previous pointer on failure.
release_activate() {
  local root=$1 new=$2 callback=$3 old=''
  old="$(release_target "$root" current)" || old=''
  release_link "$root" current "$new" || return 1
  if "$callback"; then
    if [[ -n "$old" && "$old" != "$new" ]]; then release_link "$root" previous "$old" || return 1; fi
    return 0
  fi
  if [[ -n "$old" ]]; then
    release_link "$root" current "$old" || return 2
    "$callback" || return 2
  else
    rm -f -- "$root/current"
  fi
  return 1
}
