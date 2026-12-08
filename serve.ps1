# serve.ps1 -- serve this folder on the LAN so the console can reach it
#
#   .\serve.ps1                 # port 8080
#   .\serve.ps1 -Port 8000
#
# Then on the PS4 browser:  http://<pc-lan-ip>:8080/kern.html
# The console must be on the same network as the PC. Windows Firewall will ask
# once for python.exe; allow it on the private network.

[CmdletBinding()]
param([int]$Port = 8080)

$ErrorActionPreference = "Stop"
$root = $PSScriptRoot

$py = (Get-Command python -ErrorAction SilentlyContinue)
if (-not $py) { $py = (Get-Command py -ErrorAction SilentlyContinue) }
if (-not $py) { Write-Host "python not on PATH -- install it or use any static server" -ForegroundColor Red; exit 1 }

$ips = @()
try {
  $ips = Get-NetIPAddress -AddressFamily IPv4 |
    Where-Object { $_.IPAddress -notlike "127.*" -and $_.IPAddress -notlike "169.254.*" } |
    Select-Object -ExpandProperty IPAddress
} catch {}

Write-Host "serving $root" -ForegroundColor Green
Write-Host "  local : http://localhost:$Port/kern.html"
foreach ($ip in $ips) { Write-Host "  console: http://${ip}:$Port/kern.html" }
Write-Host ""
Write-Host "kern.html expects the chain modules from https://webkitty.arabpixel.net;" -ForegroundColor Yellow
Write-Host "the console needs internet access for those, the page itself is local." -ForegroundColor Yellow
Write-Host ""

& $py.Source -m http.server $Port --directory $root
