<#
.SYNOPSIS
    Deja Mini-SIEM funcionando solo: arranca al iniciar sesion, se reinicia si se cae,
    se actualiza desde GitHub y aparece como app en el menu Inicio.

.EXAMPLE
    # PowerShell como administrador:
    powershell -ExecutionPolicy Bypass -File agents\instalar-minisiem.ps1

.EXAMPLE
    # Ademas, abre el puerto de syslog a tu red local para recibir logs de otros equipos:
    powershell -ExecutionPolicy Bypass -File agents\instalar-minisiem.ps1 -AbrirRed

.EXAMPLE
    powershell -ExecutionPolicy Bypass -File agents\instalar-minisiem.ps1 -Desinstalar

.NOTES
    La tarea corre con tu usuario y privilegios elevados (Security necesita administrador,
    y tu usuario tiene las credenciales de git para actualizar). Por eso arranca al iniciar
    sesion, no antes.
#>
#Requires -RunAsAdministrator
param([switch]$AbrirRed, [switch]$Desinstalar)

$ErrorActionPreference = "Stop"
$repo = Split-Path $PSScriptRoot -Parent
$tarea = "Mini-SIEM"
$acceso = Join-Path ([Environment]::GetFolderPath("Programs")) "Mini-SIEM.lnk"
$regla = "Mini-SIEM syslog"

if ($Desinstalar) {
    Stop-ScheduledTask -TaskName $tarea -ErrorAction SilentlyContinue
    Unregister-ScheduledTask -TaskName $tarea -Confirm:$false -ErrorAction SilentlyContinue
    Remove-Item $acceso -ErrorAction SilentlyContinue
    Get-NetFirewallRule -DisplayName "$regla*" -ErrorAction SilentlyContinue | Remove-NetFirewallRule
    Write-Host "Desinstalado. Tus datos y tu configuracion siguen en $repo"
    return
}

$python = (Get-Command python -ErrorAction Stop).Source
Write-Host "Python: $python"
& $python -m pip install --quiet -r (Join-Path $repo "requirements.txt")

$servicio = Join-Path $PSScriptRoot "minisiem-servicio.ps1"
$accion = New-ScheduledTaskAction -Execute "powershell.exe" -WorkingDirectory $repo -Argument (
    "-NoProfile -WindowStyle Hidden -ExecutionPolicy Bypass -File `"$servicio`" -Python `"$python`"")
$usuario = "$env:USERDOMAIN\$env:USERNAME"
$disparador = New-ScheduledTaskTrigger -AtLogOn -User $usuario
$principal = New-ScheduledTaskPrincipal -UserId $usuario -LogonType Interactive -RunLevel Highest
$ajustes = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries `
    -ExecutionTimeLimit ([TimeSpan]::Zero) -MultipleInstances IgnoreNew -StartWhenAvailable
Register-ScheduledTask -TaskName $tarea -Action $accion -Trigger $disparador -Principal $principal `
    -Settings $ajustes -Description "Mini-SIEM: ingesta, deteccion y panel web" -Force | Out-Null
Start-ScheduledTask -TaskName $tarea
Write-Host "Tarea programada creada y en marcha."

# Acceso en el menu Inicio: abre el panel en su propia ventana, como una app
$edge = @("${env:ProgramFiles(x86)}\Microsoft\Edge\Application\msedge.exe",
          "$env:ProgramFiles\Microsoft\Edge\Application\msedge.exe") | Where-Object { Test-Path $_ } | Select-Object -First 1
if ($edge) {
    $lnk = (New-Object -ComObject WScript.Shell).CreateShortcut($acceso)
    $lnk.TargetPath = $edge
    $lnk.Arguments = "--app=http://localhost:8080"
    $lnk.Description = "Panel de Mini-SIEM"
    $lnk.Save()
    Write-Host "Acceso 'Mini-SIEM' creado en el menu Inicio."
}

if ($AbrirRed) {
    Get-NetFirewallRule -DisplayName "$regla*" -ErrorAction SilentlyContinue | Remove-NetFirewallRule
    foreach ($proto in "UDP", "TCP") {
        New-NetFirewallRule -DisplayName "$regla $proto" -Direction Inbound -Action Allow -Protocol $proto `
            -LocalPort 5514, 6514 -RemoteAddress LocalSubnet -Profile Private | Out-Null
    }
    Write-Host "Puerto de syslog abierto solo a tu red local (perfil Privado)."
}
Write-Host "Listo. Panel: http://localhost:8080  Registro: $repo\data\servicio.log"
