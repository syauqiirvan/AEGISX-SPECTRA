$root = $PSScriptRoot
$py = Join-Path $root "AEGISX\Backend\.venv\Scripts\pythonw.exe"
if (-not (Test-Path $py)) { Write-Error "Backend\.venv belum ada"; exit 1 }
$action = New-ScheduledTaskAction -Execute $py -Argument "`"$root\controller.py`"" -WorkingDirectory $root
$trigger = New-ScheduledTaskTrigger -AtLogOn -User "$env:USERDOMAIN\$env:USERNAME"
$principal = New-ScheduledTaskPrincipal -UserId "$env:USERDOMAIN\$env:USERNAME" -RunLevel Highest -LogonType Interactive
$settings = New-ScheduledTaskSettingsSet -ExecutionTimeLimit 0 -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -RestartCount 3 -RestartInterval (New-TimeSpan -Minutes 1)
Register-ScheduledTask -TaskName PersonalEDR -Action $action -Trigger $trigger -Principal $principal -Settings $settings -Force
Start-ScheduledTask -TaskName PersonalEDR
