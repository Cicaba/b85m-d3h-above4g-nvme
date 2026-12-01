#!/usr/bin/env bash
# usage: dis.sh <module> info | dis <rva|va|off> <start_hex> <size_hex> | hex <rva|va|off> <start_hex> <size_hex>
W="/c/Users/CicAda/AppData/Local/Temp/b85mod/f15"
exec /d/ENV/Python312/python -I "$(dirname "$(readlink -f "$0")")/disasm.py" "$(cygpath -w "$W/../pylib")" "$(cygpath -w "$W/mods/$1.efi")" "${@:2}"
