# VetLock Live gVisor (`runsc`) Sandbox Validation Runbook

**Status on Current Development Host (Windows 11):** `BLOCKED`  
**Reason:** Host (`Windows-11-10.0.26300-SP0`) has no WSL2 Linux distribution, no Docker daemon, and no gVisor (`runsc`) runtime installed. Mocked integration tests (`tests/test_gvisor_exec.py`, 13 passed) verify command construction, `0o600` `--env-file` delivery, audit log parsing, and fail-closed `runtime_unavailable` behavior, but **do not substitute for live container validation**.

Use this runbook on an authorized Linux host with rootless Docker and gVisor (`runsc`) installed to complete live end-to-end verification (`VL-006`).

---

## 1. Prerequisites (Authorized Linux Host)

- Ubuntu 22.04 / 24.04+ (x86_64 or arm64) with Python `3.12` or `3.13`
- Rootless Docker Engine installed and running
- gVisor (`runsc`) installed and registered as a Docker runtime (`"runsc"` visible in `docker info --format '{{json .Runtimes}}'`)
- VetLock installed in an isolated virtual environment (`pip install -e ".[dev,live]"`)

Verify runtime availability before running tests:

```bash
docker info --format '{{json .Runtimes}}'
python -c "from vetlock.sandbox.gvisor_exec import check_gvisor_runtime; print(check_gvisor_runtime())"
```

Expected output:
`RuntimeAvailability(docker_available=True, runsc_available=True, docker_path='...', reason=None)`

---

## 2. Automated Pytest Live gVisor Suite

Run the built-in live gVisor test using benign local fixtures:

```bash
python -m pytest tests/test_gvisor_exec.py -m gvisor -v
```

Record:
- Exact pytest pass/fail/skip count and duration
- Host kernel (`uname -a`), Docker version (`docker --version`), `runsc --version`

---

## 3. Operational Behavior Verification Checklist

Execute each check using benign local fixtures only (never untrusted third-party binaries or offensive payloads):

### 3.1 Runtime Availability Detection
```bash
python -c "from vetlock.sandbox.gvisor_exec import check_gvisor_runtime; avail = check_gvisor_runtime(); assert avail.docker_available and avail.runsc_available, avail"
```

### 3.2 Benign Startup, Completion & Honest Capability Reporting
```bash
vetlock sandbox run \
  --cmd python3 \
  --arg -c \
  --arg "print('vetlock-gvisor-smoke-ok')" \
  --runtime gvisor \
  --gvisor-image python:3.12-slim \
  --timeout 20 \
  --json
```
Verify:
- Exit code `0`, `verdict == "clean"`, `isolation_level == "gvisor_container"`
- `measured_rules == ["VL502"]` (stdout/stderr inspected)
- `unmeasured_rules == ["VL501", "VL503", "VL504", "VL505"]` on stock `python:3.12-slim` (honestly noting `/vetlock-audit/{strace.log,sinkhole.log,mcp_probe.json}` were not emitted by an uninstrumented image)

### 3.3 Instrumented Audit Image Verification (Full `VL501`–`VL505`)
To measure `VL501` (canary file read), `VL503` (sinkhole beacon), `VL504` (process exec), and `VL505` (stateful MCP rug pull) inside `--runtime gvisor`, use a Linux container image whose entrypoint wraps the target command with `strace -f -o /vetlock-audit/strace.log`, local sinkhole capture (`/vetlock-audit/sinkhole.log`), and MCP probe output (`/vetlock-audit/mcp_probe.json`), then verify:
- All 5 rule IDs appear in `measured_rules` (`unmeasured_rules == []`).
- Benign fixture returns `verdict == "clean"`.
- Benign canary-echo test prints a synthetic `VLHONEY...` value from `os.environ` -> fires `VL502` (`verdict == "malicious"`, exit code `1`).

### 3.4 Timeout Handling & Orphan Container Cleanup
```bash
vetlock sandbox run \
  --cmd python3 \
  --arg -c \
  --arg "import time; time.sleep(30)" \
  --runtime gvisor \
  --gvisor-image python:3.12-slim \
  --timeout 3 \
  --json
```
Verify:
- Exits non-zero (`2`) with `verdict == "error"` and timeout message.
- Zero orphaned containers remain: `docker ps -a --filter "name=vetlock-sandbox-"` returns empty.
- Zero temporary `--env-file` or honeypot directories remain in `/tmp`.

### 3.5 Unavailable Runtime Fail-Closed Check
```bash
PATH=/usr/bin:/bin /path/to/.venv/bin/vetlock sandbox run --cmd python3 --arg -c --arg "print(1)" --runtime gvisor --json
```
(Or run on a host without `docker` / `runsc`.) Verify exit code `2`, `verdict == "error"`, `"runtime_unavailable"` in error message, and never `verdict == "clean"`.

---

## 4. Evidence Recording Template

After completing the live Linux run, append results to `docs/PROJECT_STATUS.md` and update `VL-006` status from `BLOCKED` to `PASS` (or `FAIL`) with:
- Date & host OS/kernel/Docker/`runsc`/Python versions
- Exact command outputs and exit codes
- Any regressions or remaining image instrumentation gaps
