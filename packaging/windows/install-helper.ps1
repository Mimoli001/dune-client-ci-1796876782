param(
    [switch]$Uninstall,
    [string]$BinaryPath = (Join-Path $PSScriptRoot 'dune-windows-helper.exe')
)

$ErrorActionPreference = 'Stop'
$serviceName = 'DuneRouter'

function Assert-NativeSuccess([string]$Operation) {
    if ($LASTEXITCODE -ne 0) {
        throw "$Operation failed with exit code $LASTEXITCODE"
    }
}

if ($Uninstall) {
    Stop-Service -Name $serviceName -ErrorAction SilentlyContinue
    & sc.exe delete $serviceName
    Assert-NativeSuccess 'Deleting the DuneRouter service'
    exit 0
}

$resolvedBinary = (Resolve-Path -LiteralPath $BinaryPath).Path
if (Get-Service -Name $serviceName -ErrorAction SilentlyContinue) {
    throw 'DuneRouter is already installed. Run this script with -Uninstall before replacing it.'
}

& sc.exe create $serviceName binPath= "`"$resolvedBinary`"" start= auto obj= LocalSystem
Assert-NativeSuccess 'Creating the DuneRouter service'
& sc.exe description $serviceName 'Dune TUN, smart routing and kill switch service'
Assert-NativeSuccess 'Describing the DuneRouter service'

try {
    Start-Service -Name $serviceName
} catch {
    & sc.exe delete $serviceName | Out-Null
    throw
}
