$list = Get-CimInstance Win32_Process | Where-Object { $_.Name -match "^(python|pythonw|node)" -and $_.ProcessId -ne $PID }
if (-not $list) { Write-Host "Tidak ada proses python/node. EDR belum nyala?"; return }
$a = @{}; Get-Process -Id $list.ProcessId -ErrorAction SilentlyContinue | ForEach-Object { $a[$_.Id] = $_.CPU }
Write-Host "Mengukur 30 detik..."
Start-Sleep 30
$rows = Get-Process -Id $list.ProcessId -ErrorAction SilentlyContinue | ForEach-Object {
    $cmd = ($list | Where-Object ProcessId -eq $_.Id).CommandLine
    [pscustomobject]@{
        PID    = $_.Id
        RAM_MB = [math]::Round($_.WorkingSet64 / 1MB)
        CPU    = [math]::Round(($_.CPU - $a[$_.Id]) / 30 / $env:NUMBER_OF_PROCESSORS * 100, 1)
        Proses = if ($cmd) { $cmd.Substring([math]::Max(0, $cmd.Length - 60)) } else { "(jalankan sebagai admin)" }
    }
}
$rows | Format-Table -AutoSize
"TOTAL RAM : {0} MB" -f ($rows | Measure-Object RAM_MB -Sum).Sum
"TOTAL CPU : {0} %" -f ($rows | Measure-Object CPU -Sum).Sum
