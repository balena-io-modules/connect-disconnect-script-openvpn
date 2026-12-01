#!/bin/sh
#
# Script run by the plugin under test/driver.c. It records how it was started
# in the file named by $TEST_OUT, which the driver then checks.

[ -n "$TEST_OUT" ] || exit 0

args="arg $0"
for arg in "$@"; do
        args="$args
arg $arg"
done

echo "$args" > "$TEST_OUT.tmp"
mv "$TEST_OUT.tmp" "$TEST_OUT"
