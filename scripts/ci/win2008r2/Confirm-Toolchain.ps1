rustc --version --verbose
cargo --version
rustup component list --installed
git rev-parse HEAD
$targets = rustc --print target-list
if ($targets -notcontains "x86_64-win7-windows-msvc") {
  throw "Rust toolchain does not recognize x86_64-win7-windows-msvc"
}
