cargo +nightly -Z build-std=std,panic_abort build --release --locked --target x86_64-win7-windows-msvc -p stalwart --no-default-features --features "sqlite postgres rocks s3 redis keep nats enterprise exchange"
if ($LASTEXITCODE -ne 0) { throw "Stalwart cross-target build failed" }
