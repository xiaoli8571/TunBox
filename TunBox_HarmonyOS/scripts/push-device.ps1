param(
  [string]$Device = '',
  [string]$Wireless = '',
  [switch]$NoBuild,
  [switch]$NoLaunch,
  [switch]$CopyToDist
)

$ErrorActionPreference = 'Stop'

# 一键推真机：clean 构建 device-debug 签名包 -> 资源编号门禁 -> hdc 覆盖安装（保留数据）
#             -> 版本校验 -> 启动
#
# 构建一律 clean assembleHap（AGENTS.md 硬规则），构建后必跑 verify-ui-resource-bindings.mjs，
# 门禁不通过就拒绝安装（新增/删除 media 资源时增量构建会让 ResourceTable 编号串位）。
#
# 用法（在 TunBox_HarmonyOS 目录下）：
#   powershell -ExecutionPolicy Bypass -File scripts\push-device.ps1
#   powershell -ExecutionPolicy Bypass -File scripts\push-device.ps1 -Wireless 192.168.10.4:39933
#   powershell -ExecutionPolicy Bypass -File scripts\push-device.ps1 -Device 192.168.10.4:39933
#   powershell -ExecutionPolicy Bypass -File scripts\push-device.ps1 -NoBuild      # 只装上次构建
#   powershell -ExecutionPolicy Bypass -File scripts\push-device.ps1 -CopyToDist   # 顺带存 dist 归档
#
# 真机只信任 device-debug 签名：AGC release profile 直装会报
#   code:9568322 signature verification failed due to not trusted app source。
# 本机可用的 debug 口令串由 DevEco 按机器加密，放在项目内 .device-signing.local.json5
# （已在 .git/info/exclude 排除，不要提交）。脚本构建时临时注入 build-profile.json5，
# 构建结束（无论成败）自动还原并跑 scripts\verify-build-profile.mjs 护栏。
#
# 构建必须用 DevEco 自带 Node（24.x）：系统 Node 26 会让 hvigor 的
# BuildNativeWithNinja 抛 "The property 'options.recursive' is no longer supported"。

$deveco   = 'C:\Program Files\Huawei\DevEco Studio'
$hvigorw  = Join-Path $deveco 'tools\hvigor\bin\hvigorw.bat'
$hdc      = Join-Path $deveco 'sdk\default\openharmony\toolchains\hdc.exe'
$nodeDir  = Join-Path $deveco 'tools\node'
$nodeExe  = Join-Path $nodeDir 'node.exe'
$jbrDir   = Join-Path $deveco 'jbr\bin'

$scriptsDir  = $PSScriptRoot
$project     = Split-Path -Parent $scriptsDir
$repo        = Split-Path -Parent $project
$appJson     = Join-Path $project 'AppScope\app.json5'
$profilePath = Join-Path $project 'build-profile.json5'
$outDir      = Join-Path $project 'entry\build\default\outputs\default'
$signedHap   = Join-Path $outDir 'entry-default-signed.hap'
$packInfo    = Join-Path $outDir 'pack.info'
$localSign   = Join-Path $project '.device-signing.local.json5'
$guard       = Join-Path $scriptsDir 'verify-build-profile.mjs'
$resourceGate = Join-Path $scriptsDir 'verify-ui-resource-bindings.mjs'

foreach ($p in @($hvigorw, $hdc, $nodeExe, $appJson, $profilePath)) {
  if (-not (Test-Path $p)) { throw "缺少必需文件或工具: $p" }
}

# 原生命令统一走这里：临时放宽 ErrorActionPreference，避免 hvigor/hdc 的
# stderr 告警被当成终止错误（PS 5.1 NativeCommandError）。
function Invoke-Native {
  param(
    [Parameter(Mandatory = $true)][string]$Exe,
    [string[]]$Arguments = @(),
    [string]$WorkDir = ''
  )
  $eap = $ErrorActionPreference
  $ErrorActionPreference = 'Continue'
  try {
    if ($WorkDir) { Push-Location $WorkDir }
    try {
      $raw = & $Exe @Arguments 2>&1
      $code = $LASTEXITCODE
    } finally {
      if ($WorkDir) { Pop-Location }
    }
  } finally {
    $ErrorActionPreference = $eap
  }
  $text = (($raw | ForEach-Object { "$_" }) -join "`n")
  return [pscustomobject]@{ Text = $text; ExitCode = $code }
}

$appText     = [IO.File]::ReadAllText($appJson)
$bundleName  = [regex]::Match($appText, '"bundleName"\s*:\s*"([^"]+)"').Groups[1].Value
$versionName = [regex]::Match($appText, '"versionName"\s*:\s*"([^"]+)"').Groups[1].Value
$versionCode = [regex]::Match($appText, '"versionCode"\s*:\s*(\d+)').Groups[1].Value
if (-not ($bundleName -and $versionName -and $versionCode)) {
  throw '无法从 AppScope/app.json5 读取 bundleName/versionName/versionCode'
}

Write-Host "== TunBox 推真机: $bundleName  $versionName ($versionCode) =="

# ── 构建环境：DevEco 自带 Node 必须排在 PATH 最前 ─────────────────────────
$env:DEVECO_SDK_HOME = Join-Path $deveco 'sdk'
$env:Path = "$nodeDir;$jbrDir;" + $env:Path
$nodeVer = (& $nodeExe -v).Trim()
$nodeMajor = [int](($nodeVer -replace '^v', '').Split('.')[0])
Write-Host "→ node = $nodeVer（DevEco 自带）"
if ($nodeMajor -ge 26) { throw "DevEco 自带 Node 为 $nodeVer，hvigor 原生构建在 Node 26 上会失败，请检查 DevEco 安装" }
$activeNode = (Get-Command node -ErrorAction SilentlyContinue).Source
if ($activeNode -and ($activeNode -notlike "$nodeDir*")) {
  Write-Warning "PATH 中的 node 解析到 $activeNode，构建可能用错 Node"
}

function Resolve-Device {
  param([string]$Requested, [string]$WirelessAddr)

  if ($Requested) { return $Requested }
  if ($WirelessAddr) {
    Write-Host "→ hdc tconn $WirelessAddr"
    (Invoke-Native -Exe $hdc -Arguments @('tconn', $WirelessAddr)).Text.Split("`n") |
      ForEach-Object { if ($_.Trim()) { Write-Host "  $($_.Trim())" } }
    Start-Sleep -Seconds 1
  }
  $listed = (Invoke-Native -Exe $hdc -Arguments @('list', 'targets')).Text
  $target = $listed.Split("`n") |
    Where-Object { $_.Trim() } |
    Where-Object { $_ -notmatch '\[Empty\]' } |
    Select-Object -First 1
  if (-not $target) {
    throw '未发现可用设备。先在手机打开「无线调试」，再：powershell -File scripts\push-device.ps1 -Wireless <手机IP>:39933'
  }
  return $target.Trim()
}

# 资源编号门禁（AGENTS.md 硬规则）：clean 构建后必须通过，失败禁止安装。
# 新增/删除 media 资源会改变 ResourceTable 编号，增量构建会让图标串位。
function Test-ResourceGate {
  if (-not (Test-Path $resourceGate)) { throw "缺少资源门禁脚本: $resourceGate" }
  $gate = Invoke-Native -Exe $nodeExe -WorkDir $project -Arguments @($resourceGate)
  ($gate.Text.Split("`n") | Where-Object { $_ -match '^PASS ' }) | ForEach-Object { Write-Host "  $_" }
  ($gate.Text.Split("`n") | Where-Object { $_ -match 'FAIL|SKIP' }) | ForEach-Object { Write-Host "  $_" }
  if (($gate.ExitCode -ne 0) -or ($gate.Text -match 'SKIP UI resource bindings') -or ($gate.Text -match 'FAIL')) {
    throw '资源编号门禁未通过: scripts\verify-ui-resource-bindings.mjs（禁止安装）'
  }
  Write-Host '→ 资源编号门禁通过'
}

function Invoke-Build {
  $original = [IO.File]::ReadAllText($profilePath)
  $patched  = $original
  $needsRestore = $false

  if ($original -notmatch 'debugKey') {
    if (-not (Test-Path $localSign)) {
      throw "缺少本机 device 签名材料: $localSign（内容是 signingConfigs 数组，需含 debugKey 与 storePassword）"
    }
    $block = [IO.File]::ReadAllText($localSign).Trim()
    if (($block -notmatch 'debugKey') -or ($block -notmatch 'storePassword')) {
      throw "$localSign 不是合法的 signingConfigs 数组"
    }
    $patched = [regex]::Replace($original, '"signingConfigs"\s*:\s*\[\s*\]', { param($m) '"signingConfigs": ' + $block })
    if ($patched -notmatch 'debugKey') { throw '向 build-profile.json5 注入 signingConfigs 失败' }
    if ($patched -notmatch '"signingConfig"\s*:') {
      $runtimeOsCount = ([regex]::Matches($patched, '"runtimeOS"\s*:\s*"HarmonyOS"')).Count
      if ($runtimeOsCount -ne 1) { throw "build-profile.json5 中 runtimeOS 声明数为 $runtimeOsCount，拒绝自动注入 signingConfig" }
      $patched = [regex]::Replace($patched, '("runtimeOS"\s*:\s*"HarmonyOS")', { param($m) $m.Groups[1].Value + ",`r`n        " + '"signingConfig": "default"' }, 1)
    }
    [IO.File]::WriteAllText($profilePath, $patched)
    $needsRestore = $true
    Write-Host '→ 已临时注入 device 签名配置（构建后自动还原）'
  } else {
    Write-Host '→ build-profile.json5 已是 device 签名模式，直接构建'
  }

  try {
    $buildStart = Get-Date
    Write-Host '→ 构建中（assembleHap, device 签名）…'
    $build = Invoke-Native -Exe $hvigorw -WorkDir $project -Arguments @(
      '--mode', 'module', '-p', 'module=entry@default', '-p', 'product=default', 'clean', 'assembleHap', '--no-daemon'
    )
    ($build.Text.Split("`n") | Select-Object -Last 8) | ForEach-Object { if ($_.Trim()) { Write-Host "  $_" } }
    if ($build.Text -notmatch 'BUILD SUCCESSFUL') {
      throw 'BUILD FAILED，详见 .hvigor\outputs\build-logs\build.log'
    }
    if (-not (Test-Path $signedHap)) { throw "构建未产出签名 HAP: $signedHap" }
    if ((Get-Item $signedHap).LastWriteTime -lt $buildStart.AddSeconds(-5)) {
      throw "签名 HAP 未在本轮构建中更新（疑似缓存）: $signedHap"
    }
    Write-Host "→ 构建成功: $signedHap"
    Test-ResourceGate
  } finally {
    if ($needsRestore) {
      [IO.File]::WriteAllText($profilePath, $original)
      Write-Host '→ 已还原 build-profile.json5（signingConfigs: []）'
      if (Test-Path $guard) {
        $check = Invoke-Native -Exe $nodeExe -WorkDir $project -Arguments @($guard)
        ($check.Text.Split("`n") | Select-Object -Last 2) | ForEach-Object { if ($_.Trim()) { Write-Host "  $_" } }
        if ($check.Text -notmatch 'ALL BUILD PROFILE CHECKS PASSED') {
          throw '构建后护栏未通过: scripts\verify-build-profile.mjs'
        }
      }
    }
  }
}

if ($NoBuild) {
  if (-not (Test-Path $signedHap)) { throw "-NoBuild 指定复用构建产物，但不存在: $signedHap" }
  Write-Host "→ 复用已构建的签名 HAP: $signedHap"
  Test-ResourceGate
} else {
  Invoke-Build
}

# 包内版本必须等于 AppScope/app.json5，避免装到旧包
if (-not (Test-Path $packInfo)) { throw "缺少 pack.info，无法核对包内版本: $packInfo" }
$pack = (Get-Content $packInfo -Raw | ConvertFrom-Json)
$packCode = [int]$pack.summary.app.version.code
$packName = [string]$pack.summary.app.version.name
if (($packCode -ne [int]$versionCode) -or ($packName -ne $versionName)) {
  throw "包内版本 $packName($packCode) 与 AppScope $versionName($versionCode) 不一致，拒绝安装"
}
Write-Host "→ 包内版本核对通过: $packName ($packCode)"

# ── 设备 ─────────────────────────────────────────────────────────────────
$dev = Resolve-Device -Requested $Device -WirelessAddr $Wireless
Write-Host "→ 设备: $dev"
$modelOut = Invoke-Native -Exe $hdc -Arguments @('-t', $dev, 'shell', 'param get const.product.model')
$model = $modelOut.Text.Trim()
if (($modelOut.ExitCode -ne 0) -or (-not $model) -or ($model -match '\[Fail\]')) {
  throw "设备不可用: $dev（先 hdc tconn <手机IP>:39933）"
}
Write-Host "→ 机型: $model"

# ── 安装 ─────────────────────────────────────────────────────────────────
Write-Host '→ 安装中（覆盖安装，保留应用数据）…'
$install = Invoke-Native -Exe $hdc -Arguments @('-t', $dev, 'install', '-r', $signedHap)
$install.Text.Split("`n") | ForEach-Object { if ($_.Trim()) { Write-Host "  $($_.Trim())" } }
if ($install.Text -notmatch 'install bundle successfully') {
  if ($install.Text -match '9568322|not trusted') {
    Write-Host '提示: 9568322 = 签名来源不受信任。真机只能装 device-debug 签名包；release 签名包仅用于 AGC 上架。'
  }
  throw '安装失败'
}

# ── 校验 + 启动 ──────────────────────────────────────────────────────────
$dump = (Invoke-Native -Exe $hdc -Arguments @('-t', $dev, 'shell', "bm dump -n $bundleName")).Text
$devName = [regex]::Matches($dump, '"versionName"\s*:\s*"([^"]+)"') |
  ForEach-Object { $_.Groups[1].Value } | Where-Object { $_ } | Select-Object -Last 1
$devCode = [regex]::Matches($dump, '"versionCode"\s*:\s*(\d+)') |
  ForEach-Object { [int]$_.Groups[1].Value } | Where-Object { $_ -gt 0 } | Select-Object -Last 1
if (($devName -ne $versionName) -or ($devCode -ne [int]$versionCode)) {
  throw "设备上报版本 $devName($devCode) 与期望 $versionName($versionCode) 不一致"
}
Write-Host "→ 设备已确认: $devName ($devCode)"

if (-not $NoLaunch) {
  $launch = Invoke-Native -Exe $hdc -Arguments @('-t', $dev, 'shell', "aa start -a EntryAbility -b $bundleName")
  if ($launch.Text -notmatch 'start ability successfully') { throw "启动失败: $($launch.Text.Trim())" }
  Write-Host '→ 已启动 EntryAbility'
  Start-Sleep -Seconds 2
  $running = (Invoke-Native -Exe $hdc -Arguments @('-t', $dev, 'shell', "ps -ef | grep $bundleName | grep -v grep")).Text
  if ($running -match [regex]::Escape($bundleName)) { Write-Host '→ 进程在跑' }
  else { Write-Warning '未在 ps 中看到应用进程，请查看设备日志' }
}

if ($CopyToDist) {
  $dist = Join-Path $repo 'dist'
  New-Item -ItemType Directory -Force $dist | Out-Null
  $dest = Join-Path $dist ("TunBox-$versionName-$versionCode-device-debug.hap")
  Copy-Item $signedHap $dest -Force
  $hash = (Get-FileHash $dest -Algorithm SHA256).Hash
  Write-Host "→ 归档: $dest"
  Write-Host "  $((Get-Item $dest).Length) B  SHA256=$hash"
}

Write-Host ''
Write-Host "完成: $bundleName $versionName ($versionCode) 已覆盖安装到 $dev"
