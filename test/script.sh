#!/bin/sh
#
# Script run by the plugin under test/driver.c. It records how it was started
# in the file named by $TEST_OUT, which the driver then checks.

[ -n "$TEST_OUT" ] || exit 0

# Collect the arguments before `set --` below replaces them
args="arg $0"
for arg in "$@"; do
        args="$args
arg $arg"
done

# Field 6 of /proc/<pid>/stat is the session id
read -r stat < /proc/$$/stat
# shellcheck disable=SC2086 # split into fields
set -- $stat
sid=$6

while read -r key value; do
        case "$key" in
        SigBlk:) sigblk=$value ;;
        SigIgn:) sigign=$value ;;
        esac
done < /proc/$$/status

{
        echo "pid $$"
        echo "sid $sid"
        echo "cwd $(readlink /proc/$$/cwd)"
        echo "umask $(umask)"
        echo "env $TEST_VAR"
        echo "sigblk $sigblk"
        echo "sigign $sigign"
        echo "$args"
} > "$TEST_OUT.tmp"
mv "$TEST_OUT.tmp" "$TEST_OUT"

# Stay a shell with the fds we were started with until the driver has
# checked them and lets us exit, or for 30s at most. Redirections and
# command substitutions would add fds, and sleep reopens closed fds 0-2 on
# /dev/null, so neither can be used here.
i=0
while [ ! -e "$TEST_OUT.go" ] && [ "$i" -lt 600 ]; do
        sleep 0.05
        i=$((i + 1))
done
