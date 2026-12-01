#!/bin/sh
# Builds the program on first use (or when a source file changed) and runs it.
# Usage: sh run.sh enc|dec|mac|verify|trace ...   (see lab4.cpp for the arguments)

DIR="$(cd "$(dirname "$0")" && pwd)"
BIN="$DIR/deslab"

needs_build=0
if [ ! -x "$BIN" ]; then
    needs_build=1
else
    for f in des.cpp key.cpp cbc.cpp lab4.cpp des.h key.h cbc.h; do
        if [ "$DIR/$f" -nt "$BIN" ]; then needs_build=1; fi
    done
fi

if [ "$needs_build" -eq 1 ]; then
    # Only the files of this lab: the folder may also contain other labs with their own main().
    # The build runs inside DIR; the program itself runs in the caller's directory,
    # so relative file names in the arguments keep working.
    (cd "$DIR" && c++ -std=c++17 -O2 -Wall -Wextra -o deslab des.cpp key.cpp cbc.cpp lab4.cpp) || exit 2
fi

exec "$BIN" "$@"
