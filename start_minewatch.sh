#!/usr/bin/env bash
cd "$(dirname "$0")" || exit 1

PY_CMD=""
if [ -x ".venv/bin/python" ]; then
    if .venv/bin/python -c "import sys; sys.exit(0 if sys.version_info >= (3,10) else 1)" >/dev/null 2>&1; then
        PY_CMD=".venv/bin/python"
    fi
fi

if [ -z "$PY_CMD" ]; then
    for cand in python3 python; do
        if command -v "$cand" >/dev/null 2>&1; then
            if "$cand" -c "import sys; sys.exit(0 if sys.version_info >= (3,10) else 1)" >/dev/null 2>&1; then
                PY_CMD="$cand"
                break
            fi
        fi
    done
fi

if [ -z "$PY_CMD" ]; then
    echo ""
    echo "[MineWatch Error] Python 3.10 or newer was not found."
    echo "[How to Fix]      On Ubuntu run: sudo apt update && sudo apt install -y python3 python3-venv python3-pip"
    echo ""
    read -r -p "Press Enter to close..."
    exit 1
fi

"$PY_CMD" "./run.py" "$@"
rc=$?
if [ "$rc" -ne 0 ]; then
    echo ""
    echo "MineWatch exited with an error (code $rc). See the message above."
    read -r -p "Press Enter to close..."
    exit "$rc"
fi
