<#
.SYNOPSIS
    Instala el agente en OTRO Windows de tu red (por ejemplo PC-SALON) para que mande sus
    eventos al SIEM. Copia este script y forward-winevents.ps1 a ese equipo y ejecutalo alli.

.EXAMPLE
    # En el otro PC, PowerShell como administrador:
    powershell -ExecutionPolicy Bypass -File instalar-agente.ps1 -Siem 192.168.1.10

.EXAMPLE
    powershell -ExecutionPolicy Bypass -File instalar-agente.ps1 -Desinstalar

.NOTES
    Corre como SYSTEM al arrancar el equipo. En el PC del SIEM hay que abrir el puerto:
    instalar-minisiem.ps1 -AbrirRed, y permitir este equipo en inputs.syslog.allow.
#>
#Requires -RunAsAdministrator
param([string]$Siem, [ValidateSet("Tcp", "Tls")][string]$Protocol = "Tcp",
      [string]$CertThumbprint = "", [switch]$Desinstalar)

$ErrorActionPreference = "Stop"
$tarea = "Mini-SIEM agente"
$dir = Join-Path $env:ProgramData "MiniSIEM"

if ($Desinstalar) {
    Stop-ScheduledTask -TaskName $tarea -ErrorAction SilentlyContinue
    Unregister-ScheduledTask -TaskName $tarea -Confirm:$false -ErrorAction SilentlyContinue
    Remove-Item $dir -Recurse -Force -ErrorAction SilentlyContinue
    Write-Host "Agente desinstalado."
    return
}
if (-not $Siem) { throw "Indica la IP del SIEM: -Siem 192.168.1.10" }

New-Item -ItemType Directory -Force $dir | Out-Null
Copy-Item (Join-Path $PSScriptRoot "forward-winevents.ps1") $dir -Force
$argumentos = "-NoProfile -WindowStyle Hidden -ExecutionPolicy Bypass -File `"$dir\forward-winevents.ps1`" -Siem $Siem -Protocol $Protocol"
if ($CertThumbprint) { $argumentos += " -CertThumbprint $CertThumbprint" }
$accion = New-ScheduledTaskAction -Execute "powershell.exe" -Argument $argumentos
$disparador = New-ScheduledTaskTrigger -AtStartup
$principal = New-ScheduledTaskPrincipal -UserId "SYSTEM" -LogonType ServiceAccount -RunLevel Highest
$ajustes = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries `
    -ExecutionTimeLimit ([TimeSpan]::Zero) -RestartCount 999 -RestartInterval (New-TimeSpan -Minutes 1)
Register-ScheduledTask -TaskName $tarea -Action $accion -Trigger $disparador -Principal $principal `
    -Settings $ajustes -Force | Out-Null
Start-ScheduledTask -TaskName $tarea
Write-Host "Agente en marcha: envia a $Siem por $Protocol y arranca con el equipo."
