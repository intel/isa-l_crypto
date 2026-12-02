#!/usr/bin/env bash

verbose=0
clang_format_min_version=18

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
    esac
done

# NUL-delimited file lists handle any file name. The list is written to a
# file, rather than piped, so that a git ls-files failure is not missed.
file_list=$(mktemp)
trap 'rm -f "$file_list"' EXIT
list_files() {
    git ls-files -z "$@" > "$file_list" || exit 1
}

bash "$(dirname "${BASH_SOURCE[0]}")/special-chars.sh" --fix || exit 1

if [ $(clang_format_version) -ge $clang_format_min_version ]; then
    echo "Formatting files using clang-format v$(clang_format_version)..."
    list_files -- '*.[c|h]'
    while IFS= read -r -d '' f; do
        [ -f "$f" ] && [ ! -L "$f" ] || continue
        [ "$verbose" -gt 0 ] && echo "formatting $f"
        "$clang_format" -style=file -i -- "$f" &
    done < "$file_list"
else
    echo "clang-format version ${clang_format_min_version}+ is required!"
fi

# wait for background processes to finish
wait

echo "Fixing trailing whitespace and dos line endings..."
list_files -- ':(exclude)intel-ipsec-mb*'
while IFS= read -r -d '' f; do
    [ -f "$f" ] && [ ! -L "$f" ] || continue
    # only rewrite files that need it, to keep timestamps of clean files intact
    if grep -q -- '[[:space:]]$' "$f" || grep -q -- $'\r' "$f"; then
        [ "$verbose" -gt 0 ] && echo "fixing whitespace on $f"
        # perl, as sed -i and \r differ between GNU and BSD (macOS) sed;
        # [^\S\n] is any whitespace except the line's newline
        perl -pi -e 's/[^\S\n]+$//; s/\r//g' -- "$f"
    fi
done < "$file_list"
