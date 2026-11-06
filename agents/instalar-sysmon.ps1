<#
.SYNOPSIS
    Instala Sysmon (Microsoft Sysinternals) con la configuracion publica de SwiftOnSecurity.
    Es la fuente que mas reglas del SIEM activa: procesos, red, registro, DNS...

.EXAMPLE
    # PowerShell como administrador:
    powershell -ExecutionPolicy Bypass -File agents\instalar-sysmon.ps1

.EXAMPLE
    powershell -ExecutionPolicy Bypass -File agents\instalar-sysmon.ps1 -Desinstalar

.NOTES
    Descarga de download.sysinternals.com y comprueba la firma de Microsoft antes de ejecutar.
    Al instalar aceptas la licencia de Sysinternals (-accepteula). Si ya esta instalado,
    actualiza su configuracion.
#>
#Requires -RunAsAdministrator
param([switch]$Desinstalar)

$ErrorActionPreference = "Stop"
[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
$dir = Join-Path $env:ProgramData "Sysmon"
New-Item -ItemType Directory -Force $dir | Out-Null
$exe = Join-Path $dir "Sysmon64.exe"
$config = Join-Path $dir "sysmonconfig.xml"

if ($Desinstalar) {
    if (Test-Path $exe) { & $exe -u }
    Write-Host "Sysmon desinstalado."
    return
}

$zip = Join-Path $dir "Sysmon.zip"
Invoke-WebRequest "https://download.sysinternals.com/files/Sysmon.zip" -OutFile $zip -UseBasicParsing
Expand-Archive $zip -DestinationPath $dir -Force
Remove-Item $zip

$firma = Get-AuthenticodeSignature $exe
if ($firma.Status -ne "Valid" -or $firma.SignerCertificate.Subject -notmatch "Microsoft") {
    throw "La firma de Sysmon64.exe no es valida: no se ejecuta. ($($firma.Status))"
}
Write-Host "Firma correcta: $($firma.SignerCertificate.Subject)"

Invoke-WebRequest "https://raw.githubusercontent.com/SwiftOnSecurity/sysmon-config/master/sysmonconfig-export.xml" `
    -OutFile $config -UseBasicParsing

if (Get-Service Sysmon64 -ErrorAction SilentlyContinue) {
    & $exe -c $config
    Write-Host "Configuracion de Sysmon actualizada."
} else {
    & $exe -accepteula -i $config
    Write-Host "Sysmon instalado."
}
Write-Host "Reinicia el SIEM para que empiece a leerlo (canal ya configurado en config.yaml)."
