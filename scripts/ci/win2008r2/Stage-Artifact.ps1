$ErrorActionPreference = "Stop"
$artifactDir = Join-Path $env:RUNNER_TEMP "stalwart-win2008r2-artifact"
$exe = "target\x86_64-win7-windows-msvc\release\stalwart.exe"
$testDir = "runtime-tests"
$extensions = "resources\extensions.json"
if (-not (Test-Path -LiteralPath $exe -PathType Leaf)) {
  throw "Expected stalwart.exe not found"
}
if (-not (Test-Path -LiteralPath $testDir -PathType Container)) {
  throw "Expected runtime-tests directory not found"
}
$testRoot = (Resolve-Path -LiteralPath $testDir).Path
$testFiles = @(Get-ChildItem -LiteralPath $testRoot -Recurse -File -Force)
if ($testFiles.Count -eq 0) {
  throw "runtime-tests directory is empty"
}
if (Test-Path -LiteralPath $artifactDir) {
  throw "Artifact staging directory already exists"
}
New-Item -ItemType Directory -Path $artifactDir | Out-Null
Copy-Item -LiteralPath $exe -Destination $artifactDir
Copy-Item -LiteralPath $testDir -Destination $artifactDir -Recurse -Force
if (Test-Path -LiteralPath $extensions -PathType Leaf) {
  Copy-Item -LiteralPath $extensions -Destination $artifactDir
} elseif ($env:GITHUB_REF_NAME -eq "win2008r2-smtp-greet") {
  throw "Expected SMTP-GREET-01 extensions.json sample not found"
}

$stagedTests = Join-Path $artifactDir "runtime-tests"
$packagedTests = @(Get-ChildItem -LiteralPath $stagedTests -Recurse -File -Force)
if ($packagedTests.Count -ne $testFiles.Count) {
  throw "Packaged runtime test file count differs from source"
}
foreach ($file in $testFiles) {
  $relative = $file.FullName.Substring($testRoot.Length + 1)
  $packaged = Join-Path $stagedTests $relative
  if (-not (Test-Path -LiteralPath $packaged -PathType Leaf)) {
    throw "Missing runtime test in staging: $relative"
  }
  $sourceHash = (Get-FileHash -LiteralPath $file.FullName -Algorithm SHA256).Hash
  $packagedHash = (Get-FileHash -LiteralPath $packaged -Algorithm SHA256).Hash
  if ($sourceHash -ne $packagedHash) {
    throw "Runtime test content changed in staging: $relative"
  }
}
Write-Host "Verified $($testFiles.Count) runtime test file(s), preserving directory layout."
Get-ChildItem -LiteralPath $artifactDir -Recurse -File -Force | Sort-Object FullName | ForEach-Object {
  $relative = $_.FullName.Substring($artifactDir.Length + 1)
  $hash = (Get-FileHash -LiteralPath $_.FullName -Algorithm SHA256).Hash
  Write-Host ("SHA256 {0} {1} bytes {2}" -f $relative, $_.Length, $hash)
}
