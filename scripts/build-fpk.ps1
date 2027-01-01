# 构建 ScmaxRelay 的 fnOS FPK 包（Windows）。
# 需要 Go >= 1.23；fnpack 缺失时自动下载官方版本。
$ErrorActionPreference = 'Stop'

$Root = Split-Path -Parent $PSScriptRoot
Set-Location $Root

$FnpackVersion = if ($env:FNPACK_VERSION) { $env:FNPACK_VERSION } else { '1.3.4' }
$GoMin = '1.23'

function Die($msg) { Write-Host "[build] 错误: $msg" -ForegroundColor Red; exit 1 }

$go = Get-Command go -ErrorAction SilentlyContinue
if (-not $go) { Die '未找到 go，请先安装 Go' }
$goVer = (& go version) -replace '^go version go', ''
if ([version]($goVer -replace '[^\d.].*$', '') -lt [version]$GoMin) { Die "Go 版本过低: $goVer" }

$Version = (Select-String -Path manifest -Pattern '^version\s*=\s*(.+)$' | Select-Object -First 1).Matches.Groups[1].Value.Trim()
if (-not $Version) { Die '无法从 manifest 读取 version' }

$Fnpack = if ($env:FNPACK) {
    $env:FNPACK
} else {
    Get-Command fnpack -ErrorAction SilentlyContinue | Select-Object -ExpandProperty Source
}
if (-not $Fnpack) {
    New-Item -ItemType Directory -Force -Path "$Root\_tools" | Out-Null
    $url = "https://static2.fnnas.com/fnpack/fnpack-$FnpackVersion-windows-amd64"
    Write-Host "[build] 下载 fnpack $FnpackVersion"
    Invoke-WebRequest -Uri $url -OutFile "$Root\_tools\fnpack.exe"
    $Fnpack = "$Root\_tools\fnpack.exe"
}

Write-Host '[build] 编译 Linux amd64 / arm64'
New-Item -ItemType Directory -Force -Path cmd\bin | Out-Null
$env:CGO_ENABLED = '0'
$env:GOOS = 'linux'; $env:GOARCH = 'amd64'
# -tags fpk：FPK 构建不含 Docker 管理令牌旁路，管理入口只有飞牛统一网关
& go build -tags fpk -trimpath -ldflags '-s -w' -o cmd\bin\relay-linux-amd64 .
if ($LASTEXITCODE -ne 0) { Die 'amd64 编译失败' }
$env:GOARCH = 'arm64'
& go build -tags fpk -trimpath -ldflags '-s -w' -o cmd\bin\relay-linux-arm64 .
if ($LASTEXITCODE -ne 0) { Die 'arm64 编译失败' }
Remove-Item Env:GOOS, Env:GOARCH, Env:CGO_ENABLED

$OutDir = "$Root\dist"
New-Item -ItemType Directory -Force -Path $OutDir | Out-Null
$Tmp = Join-Path ([IO.Path]::GetTempPath()) ("scmax-fpk-" + [guid]::NewGuid().ToString('N'))

function Build-Variant($variant, $plat) {
    $stage = Join-Path $Tmp $variant
    New-Item -ItemType Directory -Force -Path "$stage\out" | Out-Null
    New-Item -ItemType Directory -Force -Path "$stage\src" | Out-Null
    # 只用版本库里的文件做暂存，避免把 .git / dist / _tools 打进包里
    # 注意：PowerShell 管道会把字节流转成字符串，所以先落盘再解包。
    $archive = Join-Path $stage "src.tar"
    & git -C $Root archive --format=tar -o $archive HEAD
    if ($LASTEXITCODE -eq 0 -and (Test-Path $archive)) {
        tar -xf $archive -C "$stage\src"
    } else {
        Copy-Item -Path "$Root\*" -Destination "$stage\src" -Recurse -Force
        Remove-Item "$stage\src\dist", "$stage\src\_tools", "$stage\src\.git" -Recurse -Force -ErrorAction SilentlyContinue
    }
    Remove-Item $archive -Force -ErrorAction SilentlyContinue
    # cmd/bin 下的二进制是构建产物（已被 .gitignore 忽略），单独补进暂存区
    New-Item -ItemType Directory -Force -Path "$stage\src\cmd\bin" | Out-Null
    Copy-Item "$Root\cmd\bin\relay-linux-*" "$stage\src\cmd\bin\" -Force
    $mf = "$stage\src\manifest"
    $txt = [IO.File]::ReadAllText($mf)
    $txt = [regex]::Replace($txt, '(?m)^platform\s*=\s*\S+\s*$', "platform     = $plat")
    [IO.File]::WriteAllText($mf, $txt, (New-Object Text.UTF8Encoding($false)))
    if ($variant -eq 'x86') { Remove-Item "$stage\src\cmd\bin\relay-linux-arm64" -Force -ErrorAction SilentlyContinue }
    if ($variant -eq 'arm') { Remove-Item "$stage\src\cmd\bin\relay-linux-amd64" -Force -ErrorAction SilentlyContinue }
    Push-Location "$stage\out"
    & $Fnpack build --nosign --directory "$stage\src" | Out-Null
    Pop-Location
    if ($LASTEXITCODE -ne 0) { Die "fnpack 打包失败: $variant" }
    python "$Root\scripts\fix-modes.py" "$stage\out\ScmaxRelay.fpk" "$OutDir\ScmaxRelay-$Version-$variant.fpk"
}

Build-Variant all all
Build-Variant x86 x86
Build-Variant arm arm

Remove-Item $Tmp -Recurse -Force -ErrorAction SilentlyContinue
Write-Host '[build] 完成：'
Get-ChildItem "$OutDir\ScmaxRelay-$Version-*.fpk" | Select-Object Name, Length
