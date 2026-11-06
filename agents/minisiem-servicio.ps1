<#
.SYNOPSIS
    Supervisor de Mini-SIEM: mantiene `python -m minisiem run` en marcha. Lo lanza la tarea
    programada de instalar-minisiem.ps1. El codigo de salida 75 significa "actualizado,
    reiniciame ya"; cualquier otra salida se reintenta a los 10 segundos.
#>
param([string]$Python = "python")

$repo = Split-Path $PSScriptRoot -Parent
Set-Location $repo
$env:MINISIEM_SUPERVISED = "1"
$env:PYTHONUTF8 = "1"
$env:PYTHONUNBUFFERED = "1"
$data = Join-Path $repo "data"
New-Item -ItemType Directory -Force $data | Out-Null
$log = Join-Path $data "servicio.log"
$err = Join-Path $data "servicio-errores.log"

while ($true) {
    foreach ($f in $log, $err) {
        if (Test-Path $f) { Move-Item $f "$f.1" -Force }     # conserva el registro anterior
    }
    $p = Start-Process -FilePath $Python -ArgumentList "-m", "minisiem", "run" -WorkingDirectory $repo `
        -WindowStyle Hidden -PassThru -Wait -RedirectStandardOutput $log -RedirectStandardError $err
    if ($p.ExitCode -ne 75) { Start-Sleep -Seconds 10 }
}
