$envFile = Join-Path $PSScriptRoot "AEGISX\Backend\.env"
if (-not (Test-Path $envFile)) { Write-Host "Tidak ketemu $envFile. Taruh script ini di folder EDR."; return }
$lines = Get-Content $envFile
"--- API key"
$lines | Where-Object { $_ -match "_KEY=" } | ForEach-Object { $k, $v = $_ -split "=", 2; "{0} : {1} karakter" -f $k, $v.Trim().Length }
$t = (($lines | Where-Object { $_ -like "EDR_ADMIN_TOKEN=*" }) -split "=", 2)[1].Trim()
foreach ($x in @(@("ip", "1.1.1.1"), @("domain", "example.org"))) {
    $b = @{ type = $x[0]; value = $x[1] } | ConvertTo-Json
    try {
        $r = Invoke-RestMethod -Method Post "http://127.0.0.1:8000/api/intel/check" -Headers @{ Authorization = "Bearer $t" } -ContentType "application/json" -Body $b
        "--- $($x[0]) : lengkap=$($r.complete), jumlah sumber=$(@($r.sources).Count)"
        $r.sources | ForEach-Object { "{0} | skor={1} | {2}" -f $_.source, $_.score, $_.detail }
    } catch { "--- $($x[0]) : ERROR $($_.Exception.Message)" }
}
