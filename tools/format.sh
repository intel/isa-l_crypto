#!/usr/bin/env bash

verbose=0
clang_format_min_version=18
# set to 1 when a fix cannot be applied, so that the script exits with failure
rc=0

function clang_format_version() {
    version_str=$("$clang_format" --version)
    regex="[0-9]+"
    if [[ $version_str =~ $regex ]]; then
        major_version="${BASH_REMATCH[0]}"
        echo $major_version
    fi
}

# set clang-format binary if not set externally
if [[ -z $CLANGFORMAT ]]; then
    clang_format="clang-format"
else
    clang_format=$CLANGFORMAT
fi

while [ -n "$*" ]; do
    case "$1" in
        -v )
            verbose=1
            shift
            ;;
        -h )
            echo format.sh [-h -v]
            exit 0
            ;;
        * )
            echo "format.sh: unknown option: $1" >&2
            echo format.sh [-h -v] >&2
            exit 1
            ;;
    esac
done

# NUL-delimited file lists handle any file name. The list is written to a
# file, rather than piped, so that a git ls-files failure is not missed.
file_list=$(mktemp)
trap 'rm -f "$file_list"' EXIT
list_files() {
    git ls-files -z "$@" > "$file_list" || exit 1
}

bash "$(dirname "${BASH_SOURCE[0]}")/special-chars.sh" --fix || rc=1

# empty when clang-format cannot be run
clang_format_major=$(clang_format_version)
if [ -n "$clang_format_major" ] && [ "$clang_format_major" -ge $clang_format_min_version ]; then
    echo "Formatting files using clang-format v$clang_format_major..."
    list_files -- '*.[c|h]'
    pids=()
    while IFS= read -r -d '' f; do
        [ -f "$f" ] && [ ! -L "$f" ] || continue
        [ "$verbose" -gt 0 ] && echo "formatting $f"
        "$clang_format" -style=file -i -- "$f" &
        pids+=($!)
    done < "$file_list"
    # wait for each background process, as a plain wait always returns 0
    clang_format_rc=0
    for pid in "${pids[@]}"; do
        wait "$pid" || clang_format_rc=1
    done
    if [ "$clang_format_rc" -gt 0 ]; then
        echo "  clang-format failed on some files"
        rc=1
    fi
else
    echo "clang-format version ${clang_format_min_version}+ is required!"
    rc=1
fi

echo "Fixing trailing whitespace and dos line endings..."
list_files -- ':(exclude)intel-ipsec-mb*'
while IFS= read -r -d '' f; do
    [ -f "$f" ] && [ ! -L "$f" ] || continue
    # only rewrite files that need it, to keep timestamps of clean files intact;
    # -I: binary files are not text, so are not checked nor modified;
    # grep exits 1 for no match and 2 for errors, such as an unreadable file
    status=0
    grep -Iq -e '[[:space:]]$' -e $'\r' -- "$f" || status=$?
    if [ "$status" -eq 1 ]; then
        continue
    elif [ "$status" -ne 0 ]; then
        echo "  File cannot be read: $f"
        rc=1
        continue
    fi
    [ "$verbose" -gt 0 ] && echo "fixing whitespace on $f"
    # perl, as sed -i and \r differ between GNU and BSD (macOS) sed;
    # [^\S\n] is any whitespace except the line's newline;
    # FATAL: perl only warns, and exits 0, when it cannot edit a file
    if ! perl -Mwarnings=FATAL,inplace -pi -e 's/[^\S\n]+$//; s/\r//g' -- "$f"; then
        echo "  File cannot be fixed: $f"
        rc=1
    fi
done < "$file_list"

[ "$rc" -gt 0 ] && echo "Format fix failed"
exit $rc
