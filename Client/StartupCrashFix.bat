<# ::
@echo off
pwsh -Command "Invoke-Expression (Get-Content '%~f0' -Raw); Invoke-Expression (FixStartupCrash -File '%~f1')"
goto :eof
#>

Function FixStartupCrash {
	Param (
        [ValidateScript({$_.Exists})]
        [IO.FileInfo]$File
    )
    Try {
        Unblock-File $File -ErrorAction Stop
        Write-Host "`e[1;32mSuccess: '$File' unblocked."
    }
    Catch {Write-Host "`e[1;31mFailed: $($_.Exception.Message)"}
    Write-Host "`e[0m"
    If ([Environment]::UserInteractive) {
        Try     {[Void][Console]::ReadKey($True)}
        Finally {Exit}
    }
}
