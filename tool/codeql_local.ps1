# Local CodeQL gate. Scans only languages whose files changed.
# Usage: pwsh tool/codeql_local.ps1 [-Base <git-ref>] [-Languages go,cpp,java,actions] [-Setup]
#   default scope: staged + unstaged + untracked files vs HEAD
#   -Base origin/main : files changed since that ref (use before push)
# Exit 1 when any finding (note and up is ignored; warning/error fail) or setup problem.
param(
  [string]$Base = 'HEAD',
  [string[]]$Languages,
  [switch]$Setup
)
# Continue (not Stop): PS 5.1 turns native stderr into ErrorRecords under 2>&1.
$ErrorActionPreference = 'Continue'
function Invoke-Native {
  param([string]$Exe, [string[]]$ArgList)
  & $Exe @ArgList 2>&1 | ForEach-Object {
    if ($_ -is [System.Management.Automation.ErrorRecord]) { $_.Exception.Message } else { $_ }
  } | Out-Host
}
$root = (git rev-parse --show-toplevel).Trim()
Set-Location $root
$codeql = Join-Path $root '.codeql\codeql.exe'
if (-not (Test-Path $codeql)) { throw "Missing $codeql. Unpack the CodeQL CLI zip into .codeql/" }
$work = Join-Path $root 'build\codeql-local'
$suite = @{
  go = 'codeql/go-queries'; cpp = 'codeql/cpp-queries'
  java = 'codeql/java-queries'; actions = 'codeql/actions-queries'
}

if ($Setup) {
  Invoke-Native $codeql (@('pack', 'download') + @($suite.Values))
  exit $LASTEXITCODE
}

$Languages = @($Languages -split ',' | Where-Object { $_ })
if (-not $Languages) {
  $files = @(git diff --name-only $Base) + @(git diff --name-only --cached $Base) +
    @(git ls-files --others --exclude-standard) | Sort-Object -Unique
  $Languages = @()
  if ($files -match '^android/gvisor/') { $Languages += 'go' }
  if ($files -match '^android/app/src/main/cpp/') { $Languages += 'cpp' }
  if ($files -match '^android/.*\.(kt|kts|java)$') { $Languages += 'java' }
  if ($files -match '^\.github/workflows/') { $Languages += 'actions' }
  if (-not $Languages) { Write-Host 'CodeQL: no scannable changes (go/cpp/kotlin/actions). Skipped.'; exit 0 }
}

# Per-language: source root, optional build command.
$ndk = Get-ChildItem (Join-Path $env:ANDROID_HOME 'ndk') -Directory -ErrorAction SilentlyContinue |
  Sort-Object Name | Select-Object -Last 1
$cfg = @{
  go = @{ build = 'go build -o NUL ./...' }
  cpp = @{ build = 'cmake --build build/codeql-local/cmake --clean-first --target tunnel_engine' }
  java = @{ build = 'android\gradlew.bat -p android --console=plain -PtunnelForgeSkipNativeBuild=true :app:compileDebugKotlin --rerun :app:compileDebugJavaWithJavac --rerun' }
  actions = @{ build = $null }
}
$lang = @{ go = 'go'; cpp = 'cpp'; java = 'java-kotlin'; actions = 'actions' }

New-Item -ItemType Directory -Force $work | Out-Null
$failed = $false
foreach ($l in $Languages) {
  Write-Host "== CodeQL: $l =="
  $db = Join-Path $work "db-$l"
  $sarif = Join-Path $work "$l.sarif"
  Remove-Item $db -Recurse -Force -ErrorAction SilentlyContinue
  if ($l -eq 'cpp') {
    # Configure outside the traced build so only compile steps are extracted.
    # Reuse a Gradle-fetched mbedTLS copy: MinGW cmake often lacks a CA bundle and cannot download.
    $mbed = Get-ChildItem build\.cxx -Recurse -Directory -Filter mbedtls-src -ErrorAction SilentlyContinue |
      Where-Object { $_.FullName -like '*\_deps\mbedtls-src' } | Select-Object -First 1
    $fc = if ($mbed) { @("-DFETCHCONTENT_SOURCE_DIR_MBEDTLS=$($mbed.FullName)") } else { @() }
    $cm = @('-S', 'android/app/src/main/cpp', '-B', 'build/codeql-local/cmake', '-G', 'Ninja', '-Wno-deprecated',
      "-DCMAKE_TOOLCHAIN_FILE=$($ndk.FullName)\build\cmake\android.toolchain.cmake",
      '-DANDROID_ABI=arm64-v8a', '-DANDROID_PLATFORM=android-31', '-DCMAKE_BUILD_TYPE=Debug') + $fc
    Invoke-Native 'cmake' $cm
    if ($LASTEXITCODE) { $failed = $true; continue }
  }
  $args1 = @('database', 'create', $db, "--language=$($lang[$l])", '--source-root', $(if ($l -eq 'go') { Join-Path $root 'android\gvisor' } else { $root }), '--overwrite')
  # CodeQL C/C++ ignores paths-ignore and emits a diagnostic warning when passed a codescanning config.
  if ($l -ne 'cpp') { $args1 += '--codescanning-config=.github/codeql/codeql-config.yml' }
  if ($cfg[$l].build) { $args1 += @('--command', $cfg[$l].build) }
  elseif ($l -eq 'actions') { $args1 += '--build-mode=none' }
  Invoke-Native $codeql $args1
  if ($LASTEXITCODE) { $failed = $true; continue }
  $analyzeArgs = @('database', 'analyze', $db, "$($suite[$l]):codeql-suites/$($lang[$l] -replace 'java-kotlin','java')-security-extended.qls",
    '--format=sarif-latest', "--output=$sarif", "--sarif-category=/language:$($lang[$l])")
  Invoke-Native $codeql $analyzeArgs
  if ($LASTEXITCODE) { $failed = $true; continue }
  $hits = @((Get-Content $sarif -Raw | ConvertFrom-Json).runs.results | Where-Object { $_.level -in 'error', 'warning' })
  foreach ($h in $hits) {
    $loc = $h.locations[0].physicalLocation
    Write-Host ("{0} {1}:{2} {3}" -f $h.ruleId, $loc.artifactLocation.uri, $loc.region.startLine, $h.message.text)
  }
  if ($hits.Count) { $failed = $true }
}
if ($failed) { Write-Host 'CodeQL: FAIL'; exit 1 }
Write-Host 'CodeQL: PASS'
