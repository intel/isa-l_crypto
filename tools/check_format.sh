#!/usr/bin/env bash

set -e
rc=0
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
	    echo check_format.sh [-h -v]
	    exit 0
	    ;;
	* )
	    echo "check_format.sh: unknown option: $1" >&2
	    echo check_format.sh [-h -v] >&2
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

# file_has <pattern> <file>: succeeds if <file> has a line matching <pattern>.
# Binary files are skipped (-I), as tools/format.sh does not modify them.
# A read error fails the check, so that the file is not treated as clean.
function file_has() {
    local status=0
    grep -Iq -- "$1" "$2" || status=$?
    if [ "$status" -gt 1 ]; then
	echo "  File cannot be read: $2"
	rc=1
    fi
    [ "$status" -eq 0 ]
}

echo "Checking format of files in the git index at $PWD"
if ! git rev-parse --is-inside-work-tree >& /dev/null; then
    echo "Not in a git repo: Fail"
    exit 1
fi

# empty when clang-format cannot be run
clang_format_major=$(clang_format_version)
if [ -n "$clang_format_major" ] && [ "$clang_format_major" -ge $clang_format_min_version ]; then
    echo "Checking C files for coding style (clang-format v$clang_format_major)..."
    list_files -- '*.[c|h]'
    while IFS= read -r -d '' f; do
	[ -f "$f" ] && [ ! -L "$f" ] || continue
	[ "$verbose" -gt 0 ] && echo "checking style on $f"
	if ! "$clang_format" -style=file --dry-run --Werror -- "$f" >/dev/null 2>&1; then
	    echo "  File found with formatting issues: $f"
	    [ "$verbose" -gt 0 ] && "$clang_format" -style=file --dry-run -- "$f"
	    rc=1
	fi
    done < "$file_list"
    [ "$rc" -gt 0 ] && echo "  Run ./tools/format.sh to fix formatting issues"
else
    echo "You do not have clang-format version ${clang_format_min_version}+" \
	"installed so your code style cannot be checked!"
    rc=1
fi

if ! bash "$(dirname "${BASH_SOURCE[0]}")/special-chars.sh" --check; then
	echo "  Run ./tools/format.sh to fix special characters"
	rc=1
fi

if hash grep; then
    echo "Checking for dos and whitespace violations..."
    list_files -- ':(exclude)intel-ipsec-mb*'
    while IFS= read -r -d '' f; do
	[ -f "$f" ] && [ ! -L "$f" ] || continue
	[ "$verbose" -gt 0 ] && echo "checking whitespace on $f"
	if file_has '[[:space:]]$' "$f"; then
	    echo "  File found with trailing whitespace: $f"
	    rc=1
	fi
	if file_has $'\r' "$f"; then
	    echo "  File found with dos formatting: $f"
	    rc=1
	fi
    done < "$file_list"
fi

echo "Checking source files for permissions..."
list_files -s -- ':(exclude)*.sh' ':(exclude)intel-ipsec-mb*'
while IFS= read -r -d '' entry; do
    perm=${entry%% *}
    f=${entry#*$'\t'}
    [ "$verbose" -gt 0 ] && echo "checking permissions on $f"
    if [ "$perm" -ne 100644 ]; then
	echo "  File found with permissions issue ($perm): $f"
	rc=1
    fi
done < "$file_list"

echo "Checking script files for permissions..."
list_files -s -- '*.sh'
while IFS= read -r -d '' entry; do
    perm=${entry%% *}
    f=${entry#*$'\t'}
    [ "$verbose" -gt 0 ] && echo "checking permissions on $f"
    if [ "$perm" -ne 100755 ]; then
	echo "  Script found with permissions issue ($perm): $f"
	rc=1
    fi
done < "$file_list"


echo "Checking for signoff in commit message..."
if ! git log -n 1 --format=%B --no-merges  | grep -q "^Signed-off-by:" ; then
    hash=`git rev-parse --short HEAD`
    echo "  Commit $hash not signed off. Please read src/CONTRIBUTING.md"
    rc=1
fi

[ "$rc" -gt 0 ] && echo Format Fail || echo Format Pass

exit $rc
