<#
.SYNOPSIS
    Activa en este Windows los registros que el SIEM necesita para ver que se ejecuta:
      - Auditoria de creacion de procesos (evento 4688) con la linea de comandos
      - Registro de bloques de script de PowerShell (evento 4104)

.EXAMPLE
    # PowerShell como administrador:
    powershell -ExecutionPolicy Bypass -File agents\activar-auditoria.ps1

.EXAMPLE
    powershell -ExecutionPolicy Bypass -File agents\activar-auditoria.ps1 -Deshacer

.NOTES
    Las lineas de comandos y los scripts quedan en el Event Log y en el SIEM: si escribes
    contrasenas en un comando, se veran ahi.
#>
#Requires -RunAsAdministrator
param([switch]$Deshacer)

$ErrorActionPreference = "Stop"
# GUID de la subcategoria "Process Creation": funciona en cualquier idioma de Windows
$subcategoria = "{0CCE922B-69AE-11D9-BED3-505054503030}"
$cmd = "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\Audit"
$ps = "HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging"

if ($Deshacer) {
    auditpol /set /subcategory:$subcategoria /success:disable | Out-Null
    Remove-ItemProperty $cmd -Name ProcessCreationIncludeCmdLine_Enabled -ErrorAction SilentlyContinue
    Remove-ItemProperty $ps -Name EnableScriptBlockLogging -ErrorAction SilentlyContinue
    Write-Host "Auditoria desactivada."
    return
}

auditpol /set /subcategory:$subcategoria /success:enable | Out-Null
New-Item $cmd -Force | Out-Null
Set-ItemProperty $cmd -Name ProcessCreationIncludeCmdLine_Enabled -Value 1 -Type DWord
New-Item $ps -Force | Out-Null
Set-ItemProperty $ps -Name EnableScriptBlockLogging -Value 1 -Type DWord
Write-Host "Activado: procesos con linea de comandos (4688) y bloques de PowerShell (4104)."
Write-Host "Actual:"
auditpol /get /subcategory:$subcategoria
