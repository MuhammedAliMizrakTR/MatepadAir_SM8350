#!/bin/sh
# zigcc-wrap: kbuild icin zig cc quir
#  1) -print-file-name=include -> zig builtin include dir (zig literal donduruyor)
#  2) -S modunda -Wp,-MMD/-MD/-MF AT + minimal .d yaz (fixdep icin)
#  3) GNU ld bayraklarini clang surucusuna -Wl, ile gecir:
#     -soname= --hash-style= --build-id -n -Bsymbolic
#     -maarch64linux/-maarch64elf* tamamen AT (lld hedefi -target ile belli)
ZINC=/usr/local/lib/python3.11/dist-packages/ziglang/lib/include
mode=link; depfile=; out=; src=
for a in "$@"; do
  case "$a" in
    -print-file-name=include) echo "$ZINC"; exit 0 ;;
    -S) mode=s ;;
    -Wp,-MMD,*) depfile=${a#-Wp,-MMD,} ;;
    -o) gets_o=1 ;;
    -MF) gets_mf=1 ;;
    *.c) src=$a ;;
  esac
  if [ "$gets_o" = 1 ]; then out=$a; gets_o=; fi
  if [ "$gets_mf" = 1 ]; then depfile=$a; gets_mf=; fi
done
n=$#; i=0
while [ "$i" -lt "$n" ]; do
  a=$1; shift
  case "$a" in
    -maarch64linux|-maarch64elf|-maarch64elfb|-maarch64linuxb) : ;;
    -soname=*|--hash-style=*|--build-id|-n|-Bsymbolic)
      set -- "$@" "-Wl,$a" ;;
    -Wp,-MMD,*|-MD|-MMD|-MF)
      if [ "$mode" = s ]; then :; else set -- "$@" "$a"; fi ;;
    *) set -- "$@" "$a" ;;
  esac
  i=$((i+1))
done
if [ "$mode" = s ]; then
  python3 -m ziglang cc -target aarch64-linux-gnu "$@"; rc=$?
  if [ $rc -eq 0 ] && [ -n "$depfile" ]; then
    printf '%s: %s\n' "$out" "$src" > "$depfile"
  fi
  exit $rc
fi
exec python3 -m ziglang cc -target aarch64-linux-gnu "$@"
