param(
    [Parameter(Mandatory = $true)]
    [string]$Tag,

    [string]$Repo = "mateo-ki/vp_core",

    [Parameter(Mandatory = $true)]
    [string]$OutFile
)

$ErrorActionPreference = "Stop"

$versionClean = $Tag.TrimStart('v')
$escapedVer = [regex]::Escape($versionClean)
$baseUrl = "https://github.com/$Repo/releases/download/$Tag"

$changelog = ""
if (Test-Path "RELEASE_NOTES.md") {
    $rawNotes = Get-Content -Encoding utf8 "RELEASE_NOTES.md" -Raw
    if ($rawNotes -match "(?ms)(^#[ \t]+[^\r\n]*?\bv$escapedVer(?:\s|$)[^\r\n]*\r?\n.*?)(?=\r?\n---\r?\n|\Z)") {
        $changelog = $matches[1].Trim()
    }
}

if ([string]::IsNullOrWhiteSpace($changelog)) {
    $changelog = "# 🚀 VP_Core $Tag 发布说明 / Release Notes"
}

function New-DownloadBadge {
    param(
        [string]$Alt,
        [string]$Label,
        [string]$Message,
        [string]$Color,
        [string]$Logo,
        [string]$AssetName
    )
    $query = "style=flat"
    if (-not [string]::IsNullOrWhiteSpace($Logo)) {
        $query += "&logo=$Logo&logoColor=white"
    }
    $badgeUrl = "https://img.shields.io/badge/$Label-$Message-$Color`?$query"
    $assetUrl = "$baseUrl/$AssetName"
    return "[![$Alt]($badgeUrl)]($assetUrl)"
}

$winBadges = @(
    (New-DownloadBadge -Alt "Windows x64 CLI (msvc)" -Label "CLI" -Message "x64_%28msvc%29" -Color "0078D6" -Logo "" -AssetName "vpcore-$Tag-x86_64-pc-windows-msvc.zip")
) -join "<br>"

$macBadges = @(
    (New-DownloadBadge -Alt "macOS Apple Silicon" -Label "Archive" -Message "Apple_Silicon" -Color "000000" -Logo "apple" -AssetName "vpcore-$Tag-aarch64-apple-darwin.tar.gz"),
    (New-DownloadBadge -Alt "macOS Intel x64" -Label "Archive" -Message "Intel_x64" -Color "0EA5E9" -Logo "apple" -AssetName "vpcore-$Tag-x86_64-apple-darwin.tar.gz")
) -join "<br>"

$linuxBadges = @(
    (New-DownloadBadge -Alt "Linux x64 Static musl" -Label "tar.gz" -Message "x64_musl" -Color "E95420" -Logo "linux" -AssetName "vpcore-$Tag-x86_64-unknown-linux-musl.tar.gz"),
    (New-DownloadBadge -Alt "Linux ARM64 Static musl" -Label "tar.gz" -Message "ARM64_musl" -Color "64748B" -Logo "linux" -AssetName "vpcore-$Tag-aarch64-unknown-linux-musl.tar.gz")
) -join "<br>"

$androidBadges = @(
    (New-DownloadBadge -Alt "Android SDK" -Label "SDK" -Message "ARMv8_%2F_ARMv7_%2F_x64" -Color "16A34A" -Logo "android" -AssetName "vpcore-android-$Tag.zip")
) -join "<br>"

$iosBadges = @(
    (New-DownloadBadge -Alt "iOS XCFramework Swift SDK" -Label "XCFramework" -Message "Swift_SDK" -Color "0EA5E9" -Logo "apple" -AssetName "vpcore-ios-$Tag.zip")
) -join "<br>"

$harmonyBadges = @(
    (New-DownloadBadge -Alt "HarmonyOS NEXT SDK zip" -Label "SDK_zip" -Message "ARM64_%2F_x64" -Color "0A59F7" -Logo "" -AssetName "vpcore-harmonyos-$Tag.zip"),
    (New-DownloadBadge -Alt "HarmonyOS NEXT SDK tar.gz" -Label "SDK_tar.gz" -Message "ARM64_%2F_x64" -Color "3B82F6" -Logo "" -AssetName "vpcore-harmonyos-$Tag.tar.gz")
) -join "<br>"

$downloadSection = @"
---

**Download based on your OS:**

| OS | Download |
| :--- | :--- |
| Windows | $winBadges |
| macOS | $macBadges |
| Linux | $linuxBadges |
| Android | $androidBadges |
| iOS | $iosBadges |
| HarmonyOS | $harmonyBadges |
"@

$outDir = Split-Path -Parent $OutFile
if (-not [string]::IsNullOrWhiteSpace($outDir)) {
    New-Item -ItemType Directory -Force -Path $outDir | Out-Null
}

$fullBody = "$changelog`n`n$downloadSection".Trim()
$utf8NoBom = New-Object System.Text.UTF8Encoding($false)
$absOut = [System.IO.Path]::GetFullPath($OutFile)
[System.IO.File]::WriteAllText($absOut, $fullBody, $utf8NoBom)
Write-Host "Generated release notes at $OutFile ($($fullBody.Length) chars)"
