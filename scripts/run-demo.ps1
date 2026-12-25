$ErrorActionPreference = "Stop"
$bytes = New-Object byte[] 32
[System.Security.Cryptography.RandomNumberGenerator]::Fill($bytes)
$env:AISF_DEMO_BOOTSTRAP_TOKEN = [Convert]::ToBase64String($bytes)
Write-Host "Temporary local bootstrap token (paste into the demo pages):"
Write-Host $env:AISF_DEMO_BOOTSTRAP_TOKEN
Write-Host "Starting AISecurityForALL demo on http://localhost:8080"
mvn -pl demo-app -am spring-boot:run
