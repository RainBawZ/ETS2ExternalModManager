<# ::
@echo off
pwsh -Command "Invoke-Expression (Get-Content '%~f0' -Raw); Invoke-Expression (FixStartupCrash -File '%~f1')"
goto :eof
#>

Function FixStartupCrash {
    Param ([String]$File)
    Write-Host "`n`n`n"

    Try {
        If ([String]::IsNullOrWhiteSpace($File)) {Throw [IO.FileNotFoundException]::New('No file specified.')}
        Unblock-File -LiteralPath $File -Confirm:$False -ErrorAction Stop
        Write-Host "`e[1;32m Success: '$File' unblocked."
    }
    Catch [IO.FileNotFoundException] {Write-Host "`e[1;31m $($_.Exception.Message)`n Drag and drop `e[0m'TSExtModMan.ps1'`e[1;31m onto this script to apply the startup fix."}
    Catch                            {Write-Host "`e[1;31m Failed: $($_.Exception.Message)"}

    Write-Host "`e[0m"

    If ([Environment]::UserInteractive) {
        Write-Host "`n`n Press any key to exit."
        Try     {[Void][Console]::ReadKey($True)}
        Finally {Exit}
    }
}
