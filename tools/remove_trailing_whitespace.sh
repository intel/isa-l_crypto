#!/bin/sh
# perl rather than sed -i, which differs between GNU and BSD (macOS) sed
# FATAL: perl only warns, and exits 0, when it cannot edit a file
perl -Mwarnings=FATAL,inplace -pi -e 's/[ \t]+$//' -- "$@"
