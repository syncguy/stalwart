$smoke = Join-Path $env:RUNNER_TEMP "win7-smoke"
cargo +nightly init --bin --name win7_smoke $smoke
if ($LASTEXITCODE -ne 0) { throw "cargo init failed" }
@'
fn main() {
    println!("Windows NT 6.1 target smoke test");
}
'@ | Set-Content -Path (Join-Path $smoke "src\main.rs") -Encoding utf8
cargo +nightly -Z build-std=std,panic_abort build --release --target x86_64-win7-windows-msvc --manifest-path (Join-Path $smoke "Cargo.toml")
if ($LASTEXITCODE -ne 0) { throw "Windows 7 target smoke build failed" }
