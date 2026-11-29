#!/bin/sh
# Start the real program in tmux and visit each view. Catches crashes that the
# library tests cannot, such as a bad link against curses.
# usage: ui.sh PSYCHIC TARGET
program=$1
target=$2

command -v tmux >/dev/null || { echo "interface: skipped (no tmux)"; exit 0; }
scope=$(cat /proc/sys/kernel/yama/ptrace_scope 2>/dev/null || echo 0)
if [ "$scope" != 0 ] && [ "$(id -u)" != 0 ]; then
    echo "interface: skipped (ptrace_scope=$scope forbids attaching)"
    exit 0
fi
echo "interface"

"$target" >/dev/null &
victim=$!
socket=psychic-test-$$
tm() { tmux -L "$socket" "$@"; }
trap 'tm kill-server 2>/dev/null; kill $victim 2>/dev/null' EXIT
trap 'exit 1' INT TERM

fail() {
    echo "  FAIL: $1"
    tm capture-pane -p
    exit 1
}
expect() { # wait up to 15 s for text to appear
    tries=0
    until tm capture-pane -p | grep -qF -- "$1"; do
        tries=$((tries + 1))
        [ $tries -lt 150 ] || fail "never saw '$1'"
        sleep 0.1
    done
}
press() { tm send-keys "$@"; }

sleep 0.5
tm new-session -d -x 80 -y 24 \
    "LC_ALL=C.UTF-8 '$program' $victim; echo EXIT=\$?; sleep 30" ||
    fail "tmux would not start"
expect "Strings "
press /; press -l zzq-ascii; press Enter; expect "zzq-ascii-marker"
press Escape; expect "v mem"
expect "| live | readable"
press w; expect "all text"; press w; expect "readable"
press n; expect "nothing to compare with yet"
press r; expect "nothing new since the last refresh"
press n; expect "v mem"
press v; expect "Registers"
press d; expect "Memory [code]"
press T; expect "Call stacks"
press f; expect "FPU and SIMD"
press '?'; expect "Help (any key closes)"
press x; press v; expect "Strings "
press P; expect "Select a process"
press Escape; expect "Strings "
press q; expect "EXIT=0"
grep -q '^TracerPid:[[:space:]]*0$' /proc/$victim/status ||
    fail "target left traced"
echo "  ok"
