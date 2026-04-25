# Compile the web-audit application into a single executable using Nuitka
# Usage:
#   .\build.ps1            # Build with default settings (with compression)
#   .\build.ps1 -NoCompression  # Build without compression (faster build time, larger executable)
# Metadata is read from config.py, so make sure to update the version and other info there before building.

[CmdletBinding()]
param(
    [switch]$NoCompression
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

function Convert-ToWindowsVersion {
    param(
        [Parameter(Mandatory = $true)]
        [string]$Version
    )

    if ([string]::IsNullOrWhiteSpace($Version)) {
        return "0.0.0.0"
    }

    $versionNumbers = [regex]::Matches($Version, "\d+")
    $parts = @()

    foreach ($match in $versionNumbers) {
        if ($parts.Count -ge 4) {
            break
        }
        $parts += [int]$match.Value
    }

    if ($parts.Count -eq 0) {
        return "0.0.0.0"
    }

    while ($parts.Count -lt 4) {
        $parts += 0
    }

    return ($parts -join ".")
}

function Resolve-PythonExecutable {
    param(
        [Parameter(Mandatory = $true)]
        [string]$ProjectRoot
    )

    $venvPython = Join-Path $ProjectRoot ".venv\Scripts\python.exe"
    if (Test-Path $venvPython) {
        return $venvPython
    }

    return "python"
}

function Get-AppMetadata {
    param(
        [Parameter(Mandatory = $true)]
        [string]$PythonExecutable
    )

    $metadataJson = & $PythonExecutable -c "import json; from config import PROJECT_NAME, APP_VERSION, APP_AUTHOR, APP_DESCRIPTION, APP_COPYRIGHT; print(json.dumps({'project_name': PROJECT_NAME, 'app_version': APP_VERSION, 'app_author': APP_AUTHOR, 'app_description': APP_DESCRIPTION, 'app_copyright': APP_COPYRIGHT}))"
    if ($LASTEXITCODE -ne 0 -or [string]::IsNullOrWhiteSpace($metadataJson)) {
        throw "Unable to read application metadata from config.py"
    }

    return $metadataJson | ConvertFrom-Json
}

function Get-NuitkaArguments {
    param(
        [Parameter(Mandatory = $true)]
        [pscustomobject]$Metadata,
        [Parameter(Mandatory = $true)]
        [string]$WindowsVersion,
        [Parameter(Mandatory = $false)]
        [string]$IconPath,
        [Parameter(Mandatory = $true)]
        [switch]$DisableCompression
    )

    $buildOptions = @(
        "--follow-imports"
        "--onefile"
        "--include-package-data=whois"
        "--output-filename=web-audit.exe"
        "--output-dir=dist"
        "--remove-output"
        "--assume-yes-for-downloads"
        "--windows-console-mode=force"
        "--company-name=$($Metadata.app_author)"
        "--product-name=$($Metadata.project_name)"
        "--file-description=$($Metadata.app_description)"
        "--file-version=$WindowsVersion"
        "--product-version=$WindowsVersion"
        "--copyright=$($Metadata.app_copyright)"
    )

    if ($DisableCompression) {
        $buildOptions += "--onefile-no-compression"
    }

    if (-not [string]::IsNullOrWhiteSpace($IconPath)) {
        $buildOptions += "--windows-icon-from-ico=$IconPath"
    }

    return $buildOptions
}

$projectRoot = $PSScriptRoot
$requirementsPath = Join-Path $projectRoot "requirements.txt"
$entryPointPath = Join-Path $projectRoot "web_audit_app.py"
$outputPath = Join-Path $projectRoot "dist\web-audit.exe"
$defaultIconPath = Join-Path $projectRoot "assets\icon\web-audit.ico"
$pythonExecutable = Resolve-PythonExecutable -ProjectRoot $projectRoot
$iconPath = $null

if (Test-Path $defaultIconPath) {
    $iconPath = $defaultIconPath
}

if (-not (Test-Path $requirementsPath)) {
    throw "Missing requirements file: $requirementsPath"
}

if (-not (Test-Path $entryPointPath)) {
    throw "Missing entry point file: $entryPointPath"
}

Write-Host "Installing dependencies..."
& $pythonExecutable -m pip install --upgrade pip
& $pythonExecutable -m pip install -r $requirementsPath

Write-Host "Reading app metadata from config.py..."
$metadata = Get-AppMetadata -PythonExecutable $pythonExecutable
$windowsVersion = Convert-ToWindowsVersion -Version ([string]$metadata.app_version)
$buildOptions = Get-NuitkaArguments -Metadata $metadata -WindowsVersion $windowsVersion -IconPath $iconPath -DisableCompression:$NoCompression

Write-Host "== Build Configuration =="
Write-Host "Using Python executable: $pythonExecutable"
Write-Host "Nuitka version: $(& $pythonExecutable -m nuitka --version)"
Write-Host "App name: $($metadata.project_name)"
Write-Host "App author/company: $($metadata.app_author)"
Write-Host "App version: $($metadata.app_version) -> Windows version: $windowsVersion"
Write-Host "App copyright: $($metadata.app_copyright)"
if ($iconPath) {
    Write-Host "App icon: $iconPath"
}
else {
    Write-Host "App icon: none (.ico not found)"
}
Write-Host "Nuitka build arguments: $($buildOptions -join ' ')"
Write-Host "Entry point: $entryPointPath"
Write-Host "========================="

Write-Host "Building onefile CLI executable with Nuitka..."
& $pythonExecutable -m nuitka @buildOptions $entryPointPath

if (-not (Test-Path $outputPath)) {
    throw "Build finished but artifact was not found: $outputPath"
}

Write-Host "== Build Output =="
Write-Host "Build process completed."
Write-Host "CLI artifact available at: $outputPath"
Write-Host "================="
