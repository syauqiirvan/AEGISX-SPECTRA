rule EDR_Test
{
    meta: description = "Rule untuk ngetes, tidak berbahaya"
    strings: $a = "EDR-YARA-TEST-STRING"
    condition: $a and filesize < 1MB
}

rule PowerShell_Download_Execute
{
    meta: description = "Script mengambil kode dari internet lalu menjalankannya"
    strings:
        $d1 = "DownloadString" nocase ascii wide
        $d2 = "DownloadFile" nocase ascii wide
        $d3 = "Invoke-WebRequest" nocase ascii wide
        $x1 = "Invoke-Expression" nocase ascii wide
        $x2 = "IEX(" nocase ascii wide
        $x3 = "IEX (" nocase ascii wide
    condition: any of ($d*) and any of ($x*) and filesize < 200KB
}

rule Script_Disables_Defender
{
    meta: description = "Script mematikan atau mengecualikan Windows Defender"
    strings:
        $a = "DisableRealtimeMonitoring" nocase ascii wide
        $b = "Add-MpPreference -Exclusion" nocase ascii wide
    condition: any of them and filesize < 500KB
}

rule Script_Destroys_Backups
{
    meta: description = "Menghapus cadangan Windows, pola umum ransomware"
    strings:
        $a = "vssadmin delete shadows" nocase ascii wide
        $b = "wmic shadowcopy delete" nocase ascii wide
        $c = "recoveryenabled no" nocase ascii wide
    condition: any of them and filesize < 5MB
}
