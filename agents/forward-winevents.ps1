<#
.SYNOPSIS
    Agente mínimo: reenvía eventos del Event Log de este equipo al Mini-SIEM.
    Ejecutar en una consola de administrador (Security lo exige).

.DESCRIPTION
    Por defecto envía por TCP con framing de RFC 6587 (conteo de octetos). El
    marcador del último evento enviado solo avanza cuando el envío ha ido bien: si
    el SIEM está caído o se corta la red, al volver reenvía desde donde lo dejó
    (el propio Event Log hace de búfer). Con -Protocol Tls el tráfico va cifrado.

    Canales por defecto: Security, System, Sysmon (si está instalado), Windows Defender
    (detecciones de malware) y PowerShell
    (4104 = bloques de script; actívalo con la directiva "Turn on PowerShell Script
    Block Logging" para tenerlos todos, sin ella Windows solo registra los sospechosos).

.EXAMPLE
    powershell -ExecutionPolicy Bypass -File forward-winevents.ps1 -Siem 192.168.1.10

.EXAMPLE
    # TLS con el certificado autofirmado del SIEM fijado por su huella (SHA-1)
    .\forward-winevents.ps1 -Siem 192.168.1.10 -Protocol Tls -CertThumbprint 3A1F...C9

.NOTES
    Para dejarlo fijo, crea una tarea programada "Al iniciar el sistema" que ejecute
    este script como SYSTEM. TCP no confirma a nivel de aplicación: si la conexión se
    corta justo al enviar, se pueden perder los últimos mensajes en vuelo.
#>
param(
    [Parameter(Mandatory = $true)][string]$Siem,
    [ValidateSet("Tcp", "Tls", "Udp")][string]$Protocol = "Tcp",
    [int]$Port = 0,
    [string[]]$Channels = @("Security", "System", "Microsoft-Windows-Sysmon/Operational",
                            "Microsoft-Windows-PowerShell/Operational",
                            "Microsoft-Windows-Windows Defender/Operational"),
    [int]$Interval = 5,
    [int]$BatchSize = 500,
    [string]$StateFile = "$env:ProgramData\minisiem-agent.json",
    [string]$CertThumbprint = "",
    [switch]$SkipCertCheck
)

$ErrorActionPreference = "Stop"
if ($Port -eq 0) { $Port = if ($Protocol -eq "Tls") { 6514 } else { 5514 } }

# --- canales que existen en este equipo --------------------------------------------
$active = @()
foreach ($c in $Channels) {
    if (Get-WinEvent -ListLog $c -ErrorAction SilentlyContinue) { $active += $c }
    else { Write-Host "Canal no disponible, se omite: $c" }
}
if (-not $active) { throw "Ningún canal disponible" }

# --- marcadores -------------------------------------------------------------------------
$state = @{}
if (Test-Path $StateFile) {
    (Get-Content $StateFile -Raw | ConvertFrom-Json).PSObject.Properties | ForEach-Object { $state[$_.Name] = [long]$_.Value }
}
foreach ($c in $active) {
    if (-not $state.ContainsKey($c)) {
        $newest = Get-WinEvent -LogName $c -MaxEvents 1 -ErrorAction SilentlyContinue
        $state[$c] = if ($newest) { [long]$newest.RecordId } else { 0 }
    }
}
function Save-State { $state | ConvertTo-Json | Set-Content -Encoding utf8 $StateFile }

# --- conexión -----------------------------------------------------------------------------
$script:client = $null
$script:stream = $null
$udp = $null
if ($Protocol -eq "Udp") { $udp = New-Object System.Net.Sockets.UdpClient }

function Close-Conn {
    if ($script:stream) { try { $script:stream.Dispose() } catch {} }
    if ($script:client) { try { $script:client.Dispose() } catch {} }
    $script:stream = $null; $script:client = $null
}

function Open-Conn {
    $c = New-Object System.Net.Sockets.TcpClient
    $c.NoDelay = $true
    $c.Connect($Siem, $Port)
    $s = $c.GetStream()
    if ($Protocol -eq "Tls") {
        $callback = [System.Net.Security.RemoteCertificateValidationCallback] {
            param($sender, $cert, $chain, $errors)
            if ($SkipCertCheck) { return $true }
            if ($CertThumbprint) { return $cert.GetCertHashString() -eq ($CertThumbprint -replace '[\s:]', '').ToUpper() }
            return $errors -eq [System.Net.Security.SslPolicyErrors]::None
        }
        $tls = New-Object System.Net.Security.SslStream($s, $false, $callback)
        $tls.AuthenticateAsClient($Siem, $null, [System.Security.Authentication.SslProtocols]::Tls12, $false)
        $s = $tls
    }
    $script:client = $c
    $script:stream = $s
}

function Send-Message([string]$json) {
    $body = [Text.Encoding]::UTF8.GetBytes($json)
    if ($udp) { [void]$udp.Send($body, $body.Length, $Siem, $Port); return }
    if (-not $script:stream) { Open-Conn }
    # RFC 6587, conteo de octetos: "<longitud> <mensaje>"
    $head = [Text.Encoding]::ASCII.GetBytes("$($body.Length) ")
    $script:stream.Write($head, 0, $head.Length)
    $script:stream.Write($body, 0, $body.Length)
    $script:stream.Flush()
}

function Convert-Event($e, [string]$channel) {
    $x = [xml]$e.ToXml()
    $o = [ordered]@{
        EventID     = $e.Id
        TimeCreated = $e.TimeCreated.ToUniversalTime().ToString("o")
        Computer    = $e.MachineName
        Channel     = $channel
        RecordId    = $e.RecordId
        Provider    = $e.ProviderName
        Level       = $e.Level
        Keywords    = ('0x{0:x}' -f $e.Keywords)
    }
    $unnamed = @()
    foreach ($d in $x.Event.EventData.Data) {
        if ($d -is [string]) { $unnamed += $d }          # <Data>texto</Data> sin Name
        elseif ($d.Name) { $o[$d.Name] = $d.'#text' }
        elseif ($d.'#text') { $unnamed += $d.'#text' }
    }
    if ($unnamed.Count -gt 0) { $o["Data"] = ($unnamed -join "`n") }   # campo Data de Sigma
    return ($o | ConvertTo-Json -Compress)
}

Write-Host "Reenviando $($active -join ', ') a ${Siem}:$Port por $Protocol"
$failures = 0
while ($true) {
    try {
        foreach ($c in $active) {
            $xpath = "*[System[EventRecordID>$($state[$c])]]"
            $events = @(Get-WinEvent -LogName $c -FilterXPath $xpath -MaxEvents $BatchSize -Oldest -ErrorAction SilentlyContinue)
            $sent = 0
            foreach ($e in $events) {
                Send-Message (Convert-Event $e $c)
                $state[$c] = [long]$e.RecordId     # solo avanza si el envío no ha fallado
                $sent++
            }
            if ($sent -gt 0) { Save-State }
        }
        if ($failures -gt 0) { Write-Host "Conexión recuperada"; $failures = 0 }
        Start-Sleep -Seconds $Interval
    }
    catch {
        Save-State
        Close-Conn
        $failures++
        $wait = [Math]::Min(60, [Math]::Pow(2, [Math]::Min($failures, 6)))
        Write-Warning "Fallo enviando al SIEM ($($_.Exception.Message)); reintento en $wait s"
        Start-Sleep -Seconds $wait
    }
}
