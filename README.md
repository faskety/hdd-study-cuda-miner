# study_cuda_miner

Native Windows CUDA miner client for the `sub.hdd.sb` mining challenge.

This package is a sanitized source distribution. It does not include local
cookies, account tokens, mined codes, browser automation helpers, build output,
or machine-specific cache files.

## What It Does

- Calls `GET /mining-api/status` to initialize a visitor session cookie.
- Calls `POST /mining-api/challenge` to fetch the current mining challenge.
- Computes Argon2id candidate digests in batches on an NVIDIA CUDA GPU.
- Sends `POST /mining-api/heartbeat` while a challenge is active.
- Sends `POST /mining-api/submit` when a digest meets the target difficulty.
- Optionally appends successful rewards to a local JSONL file.

The hashed payload format is:

```text
seed:round_id:visitor_id:challenge_id:session_salt:nonce
```

## Included

- `src/main.cpp`: miner implementation.
- `CMakeLists.txt`: CMake build definition.
- `build.ps1`: Windows/MSVC/CUDA build helper.
- `third_party/argon2-gpu`: minimal CUDA Argon2 sources required by CMake.
- `third_party/json/single_include`: nlohmann JSON single header.
- Third-party license files.

## Excluded

- `codes.jsonl`: mined invite/balance codes.
- `cookies.txt` and `status.json`: local runtime state.
- `build/`: binaries and machine-specific CMake cache.
- `research/`: benchmark/research branches not needed for this build.
- `tools/redeem_balance_codes_via_cdp.mjs`: browser-auth redemption helper.
- `out*.txt`, `err*.txt`, and other local logs.

## Requirements

- Windows.
- Visual Studio Build Tools with the C++ workload.
- CMake 3.26 or newer.
- Ninja.
- NVIDIA CUDA Toolkit.
- An NVIDIA GPU with a working CUDA driver.

## Build

```powershell
.\build.ps1
```

The executable is written to:

```text
build\study_cuda_miner.exe
```

## Smoke Tests

List CUDA devices:

```powershell
.\build\study_cuda_miner.exe --list-devices
```

Run an offline CUDA Argon2 benchmark without contacting the service:

```powershell
.\build\study_cuda_miner.exe --benchmark-only --batch-size 2 --max-batches 1
```

Run one online challenge batch:

```powershell
.\build\study_cuda_miner.exe --batch-size 2 --max-batches 1
```

## Typical Usage

Continuous mining with JSONL output:

```powershell
.\build\study_cuda_miner.exe --continuous --batch-size 230 --kernel-mode oneshot --no-precompute --output-jsonl .\codes.jsonl
```

Prefer balance rewards:

```powershell
.\build\study_cuda_miner.exe --continuous --batch-size 230 --kernel-mode oneshot --no-precompute --preference balance --output-jsonl .\codes.jsonl
```

Use a Clash/Mihomo REST controller for optional IP rotation:

```powershell
.\build\study_cuda_miner.exe --continuous --batch-size 230 --kernel-mode oneshot --no-precompute --rotate-on-daily-quota --clash-controller http://127.0.0.1:9097 --clash-secret YOUR_SECRET --clash-group YOUR_GROUP
```

Do not commit or share a real `--clash-secret` value. The JSONL output may
contain usable reward codes, so keep it private.

## Notes

- The HTTP layer uses WinHTTP, so this implementation is Windows-only.
- The default `--base-url` is `https://sub.hdd.sb`.
- The default reward preference is `balance`.
- By default, the first GPU result in each challenge is checked against a CPU
  Argon2id reference digest.
- If `daily_quota_reached` is returned, the miner first resets its in-memory
  visitor cookies and retries. Clash/Mihomo rotation is only used when enabled.
