# Windows NT 6.1 CI scripts

The workflow [win2008r2.yml](../../../.github/workflows/win2008r2.yml) runs these scripts with PowerShell 7 (`pwsh`) on the Windows 2022 GitHub Actions runner, from the repository root, in this order:

| Script | Purpose |
| --- | --- |
| `Confirm-Toolchain.ps1` | Report Rust toolchain, installed components, source SHA and target availability. |
| `Test-Win7Target.ps1` | Compile a minimal Rust program for the NT 6.1 target. |
| `Build-Stalwart.ps1` | Compile the locked release build with the existing feature set. |
| `Stage-Artifact.ps1` | Stage the executable, complete runtime-tests directory and required extensions sample; validate and log file hashes. |

The workflow owns runner/toolchain setup, environment, ordering, triggers and artifact upload. The scripts are dot-sourced per step to preserve the previous inline PowerShell behavior. They expect the GitHub Actions runner environment; they are not the PowerShell scripts intended to execute on Server 2008 R2.

Operator-side checks remain in [runtime-tests/](../../../runtime-tests/). CI scripts and this README are not included in the runtime ZIP.
