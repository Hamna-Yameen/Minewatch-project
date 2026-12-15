[![Open in GitHub Codespaces](https://github.com/codespaces/badge.svg)](https://codespaces.new/Hamna-Yameen/Minewatch-project)

---
# MineWatch: Behavior-Based Cryptojacking Detection

![CI](../../actions/workflows/ci.yml/badge.svg)

Information Security course project. **Author:** _YOUR NAME_, _DEGREE / UNIVERSITY_ (edit this line).

MineWatch watches the processes on one computer and scores each one by **behavior** (CPU pattern, mining-pool connection, folder, parent process, startup entry) instead of looking for a known virus file. Every score comes with reasons that add up to it. MineWatch **never kills anything by itself**: a person must confirm every termination.

> **Lab use only.** There is no real mining code and no malware. The simulator burns CPU with a harmless loop and connects only to a fake pool on `127.0.0.1`. Nothing is sent to the internet. Internet is needed only once, on first launch, to install `psutil` and `Flask`.
>
> ## For Sir: Run in Browser (No Installation)

1. Click the green **<> Code** button → **Codespaces** → **Create codespace on main**.
2. In the terminal, run:
   pip install -r requirements.txt
   python run.py
3. Open the Ports tab and click the globe icon next to the port link (e.g., http://127.0.0.1:5000).

## Run it (no typed commands)

### Windows 10 / 11
1. Install **Python 3.10 or newer** from python.org and tick **Add Python to PATH**.
2. Download the ZIP (or clone the repo) and extract it. Any folder is fine, including ones with spaces.
3. Double-click **`Start MineWatch.bat`**.
4. First run only: it creates `.venv` and installs the packages (needs internet). It then starts the fake pool, backend and agent, and opens the dashboard in its own window.
5. To stop: close the black window (or press Ctrl+C). This also stops any running test.

### Ubuntu
1. Extract the ZIP, then run once: `chmod +x start_minewatch.sh`
2. Double-click `start_minewatch.sh` (Run in Terminal), or run `./start_minewatch.sh`.
3. If it reports that `python3-venv` is missing: `sudo apt update && sudo apt install -y python3 python3-venv python3-pip`

**Important:** the dashboard opens from a secure one-time link. If you close the dashboard window by mistake, close the black window and start MineWatch again. To get the link printed in the terminal instead, run `python run.py --no-browser`.

## How to demo (Control Center tab)
Press **Launch** on one test card, watch the banner and the score, then press **Stop / terminate this test**. One test runs at a time.

| Test card | What it simulates | Typical result |
|---|---|---|
| Crypto miner | High CPU plus connection to the fake pool | **Likely miner** (about 80 to 85) |
| Miner in temp folder | Same, started from `lab_temp/` | **Likely miner** |
| Miner with startup entry | Temp miner plus a practice startup entry | **Likely miner** (highest score) |
| Quiet miner | Low CPU, still talks to the pool | Suspicious, then **Likely miner** once the connection stays open |
| Normal heavy program | High CPU, no pool connection | **Suspicious at most**, never Likely miner |

Exact numbers vary a little with your machine's load. Always read the reasons in **Process Detail**.

## How scoring works
The score is the sum of the rules that apply (minimum 0). It is recalculated every sample.

| Rule | Points |
|---|---|
| Connection to a mining port (3333, 4444, 5555, 14444) or a host containing pool/xmr/stratum/monero | +40 |
| That mining connection stays open (300 s; 20 s in demo mode) | +10 |
| CPU at or above 70% in 90% of samples over the short window (2 min; 15 s demo) | +20 |
| Same over the long window (10 min; 30 s demo). Replaces the +20, does not add | +25 |
| Runs from a temp folder | +20 |
| Runs from a trusted folder (Program Files, /usr/bin, ...) | -10 |
| Random-looking name, or a system-process name outside the system folder | +10 |
| Started by a shell or interpreter (cmd, powershell, bash, python, node, ...) | +10 |
| New startup entry that points to the process | +15 |

**Labels:** 0 to 29 Normal, 30 to 59 Suspicious, 60 or more Likely miner. The first sample of a process is not scored. Processes MineWatch is not allowed to read are shown as Unscored, never as Normal.

## Architecture
- **Agent** (`agent/`): samples processes, connections and startup entries, scores them, sends results to the backend, and carries out confirmed terminate commands.
- **Backend** (`backend/`): Flask server on `127.0.0.1:5050`, SQLite storage, serves the dashboard.
- **Dashboard** (`dashboard/`): Control Center, Overview, Process Detail, Alerts History, Safe List.
- **Simulator** (`simulator/`, `lab_temp/`): the harmless test programs and the fake pool.
- **Launcher** (`run.py`, `Start MineWatch.bat`, `start_minewatch.sh`): sets up `.venv` and starts everything.

## Security design
- Everything binds to `127.0.0.1` only. Requests with a wrong Host or Origin header are rejected (403).
- The agent uses a secret token. The dashboard uses a one-time launch key that becomes a session cookie. Requests without authentication get 401.
- Terminate needs a person's confirmation, expires after 2 minutes, and the agent re-checks PID + name + start time before killing (protects against PID reuse). Protected system processes and MineWatch's own processes are refused. A stop request is sent first, then a force kill after 5 seconds.
- The Safe List trusts a program only when both its **name and full path** match, so a miner renamed to `svchost.exe` is not trusted.
- All text shown in the dashboard is escaped, and SQL is parameterized.

## Tests and evaluation
```
.venv\Scripts\python -m pip install -r requirements-dev.txt   (Windows)
.venv/bin/python -m pip install -r requirements-dev.txt       (Ubuntu)
python -m pytest -v
python eval/evaluate.py
```
The evaluation uses a small set of hand-written miner and normal cases plus a live timing and overhead check. Treat its 100% / 0% as a sanity check on the rules, not as a real-world accuracy figure.

## Known limitations
- **Other ports are missed.** A miner on a port outside the list, with no pool-like hostname, gets no network points. Low-CPU, unknown-port miners can stay under the thresholds.
- **False alarms are possible.** A legitimate program using a listed port, or a heavy job started from a shell or interpreter, can look suspicious.
- **Hostnames are often unavailable** offline, so network detection mostly relies on ports.
- **No self-protection.** MineWatch runs as a normal user program with no kernel driver, so a privileged user or malware can stop it.
- Single machine only. This is a course prototype, not an endpoint security product.

## License
MIT (add a `LICENSE` file before publishing).
