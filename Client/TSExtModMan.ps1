#STR_version=4.1.0;
#STR_profile=***GAME_PROFILE_PLACEHOLDER***;
#NUM_start=0;
#NUM_validatesteam=0;
#NUM_purge=0;
#NUM_noconfig=0;
#STR_loadorder=Default;
#NUM_unused=0;
#STR_server=http://your.domain/repo;
#STR_offlinedata={};
#NUM_logretention=0;
#NUM_experimental=0;
#STR_targetgame=ETS2;
#NUM_autobackup=1;
#NUM_retainlogs=1;
#STR_atsprofile=***GAME_PROFILE_PLACEHOLDER***;
#NUM_drawingspeed=250;
#NUM_validatemods=1;
#PERSIST_END

#***GAME_PROFILE_PLACEHOLDER***

#region License
<#
    MIT License

    Copyright (c) 2026 Kasper Barstad

    Permission is hereby granted, free of charge, to any person obtaining a copy
    of this software and associated documentation files (the "Software"), to deal
    in the Software without restriction, including without limitation the rights
    to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
    copies of the Software, and to permit persons to whom the Software is furnished
    to do so, subject to the following conditions:

    The above copyright notice and this permission notice shall be included in all
    copies or substantial portions of the Software.

    THE SOFTWARE IS PROVIDED "AS IS," WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
    IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY, FITNESS
    FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE AUTHORS OR
    COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER LIABILITY, WHETHER
    IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM, OUT OF OR IN
    CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE SOFTWARE.
#>
#endregion

#Requires -Version 7

# TODO: Implement ANSI text formatting                                 ### In progress - ANSI subsystem implemented, gradually replacing calls to Write-HostX, Write-HostFancy, etc.
# TODO: Add core mod management (ReShade, Snowymoon - DLL/"hook" mods) ### Is it really needed?
# TODO: Implement Test-GameConfiguration                               ### In progress: Get-GameConfig, Set-GameConfig and New-GameConfigValues implemented thus far
# TODO: Fix self-restart                                               ### Figure out why it doesn't work first
# TODO: Improve GUI/Form functionality and layout                      ### Man, a feature-complete GUI - in a PowerShell script... Wouldn't that be something..

#region Initialization
Param (
    [Parameter(Position = 0)][String]$InputParam,
    [ValidateSet('ETS2', 'ATS')][String]$_Game
)

If (!$PSBoundParameters.ContainsKey('InputParam')) {
    [Diagnostics.Stopwatch]$T__LoadTimer = [Diagnostics.Stopwatch]::StartNew()
    [DateTime]$T__LoadTime               = [DateTime]::Now
    [String]$Global:SessionId            = (Get-FileHash -InputStream ([IO.MemoryStream]::New([Byte[]][Char[]]$T__LoadTime.ToString())) -Algorithm MD5).Hash.Substring(0, 8)
    [String]$T__Game                     = $_Game
    [String]$T__Tab                      = ' ' * 4
    [String]$T__Message                  = '. . .  L O A D I N G  . . .'
    [String]$T__SessionStr               = " Session ID: $Global:SessionId"
    $T__Message                          = ' ' * [Math]::Max(0, [Math]::Floor(($Host.UI.RawUI.WindowSize.Width - $T__Message.Length) / 2) - $T__SessionStr.Length) + $T__Message

    If ($T__Game -NotIn 'ETS2', 'ATS') {
        [Collections.Generic.List[String]]$T__Data = [Collections.Generic.List[String]]::New()

        If ($PSVersionTable.PSVersion.Major -lt 7) {
            [IO.StreamReader]$T__Reader = [IO.StreamReader]::New($PSCommandPath)
            Try {While ($T__Reader.Peek() -ne -1) {
                [String]$T__Line = $T__Reader.ReadLine()
                If ($T__Line -eq '#PERSIST_END') {Break}
                Else                             {$T__Data.Add($T__Line)}
            }}
            Catch   {[Collections.Generic.List[String]]$T__Data = [Collections.Generic.List[String]]::New([String[]]@('#STR_targetgame=XXXX;'))}
            Finally {[Void]$T__Reader.Dispose(); Remove-Variable T__Reader, T__Line -EA 0}
        }
        Else {
            [Threading.CancellationTokenSource]$T__tSrc            = [Threading.CancellationTokenSource]::New()
            [Collections.Generic.IAsyncEnumerable[String]]$T__Enm  = [IO.File]::ReadLinesAsync($PSCommandPath, $T__tSrc.Token)
            [Collections.Generic.IAsyncEnumerator[String]]$T__Feed = $T__Enm.GetAsyncEnumerator($T__tSrc.Token)

            Try {While ($T__Feed.MoveNextAsync().AsTask().Result -And !$T__tSrc.IsCancellationRequested) {
                If ($T__Feed.Current -eq '#PERSIST_END') {$T__tSrc.Cancel(); Break}
                Else                                     {$T__Data.Add($T__Feed.Current)} 
            }}
            Catch   {[Collections.Generic.List[String]]$T__Data = [Collections.Generic.List[String]]::New([String[]]@('#STR_targetgame=XXXX;'))}
            Finally {
                If ($Null -ne $T__Feed) {[Void]$T__Feed.DisposeAsync()}
                If ($Null -ne $T__tSrc) {[Void]$T__tSrc.Dispose()}

                Remove-Variable T__tSrc, T__Enm, T__Feed -EA 0
            }
        }

        Switch (($T__Data | Where-Object {$_ -Match '^#STR_targetgame=\w+;$'}) | ForEach-Object {[Regex]::Match($_, '(?<=^#STR_targetgame=)\w+(?=;$)').Value}) {
            {$_ -In 'ETS2', 'ATS'} {[String]$T__Game = $_; Break}

            Default {
                # Windows: ...\Documents\<Game>\mod | Linux (native or Proton prefix): .../<Game>/mod
                [String]$T__OsDependentPattern = ('(?<=[/\\])(?:Euro Truck Simulator 2|American Truck Simulator)(?=[/\\]mod[/\\]?$)', '(?<=\\Documents\\)[ \w]+(?=\\?)')[[Int]$IsWindows]
                [String]$T__Game = ([Regex]::Match($PSScriptRoot, $T__OsDependentPattern).Value -Split ' ' | ForEach-Object {$_[0]}) -Join ''

                If ($T__Game -NotIn 'ETS2', 'ATS') {
                    Try {[Console]::CursorVisible = $True} Catch {}
                    Write-Host -NoNewline -ForegroundColor Red 'Failed to auto-detect sim name. '
                    Write-Host -NoNewline 'Select manually [0: ETS2 | 1: ATS | ESC: Exit]'
                    
                    Try {While ([Console]::KeyAvailable) {[Void][Console]::ReadKey($True)}} Catch {}

                    Do {
                        If ($Null -ne $T__In) {Try {[Console]::Beep(700, 250)} Catch {Write-Host -NoNewline "`a"}}
                        [Byte]$T__In = [Int][Console]::ReadKey($True).Key
                        If ($T__In -eq 27) {Exit}
                    } Until ($T__In -In [Byte[]][Char[]]'01')

                    Clear-Host
                    [String]$T__Game = ('ETS2', 'ATS')[$T__In - 48]

                    Remove-Variable T__Data, T__OsDependentPattern, T__In -EA 0

                    Break
                }
            }
        }
    }
    
    [String]$T__GameMode = "Targeting: $T__Game "

    [Hashtable]$T__LoadSplat_Session = @{
        Object          = "`n$T__SessionStr"
        ForegroundColor = [ConsoleColor]::DarkGray
        BackgroundColor = [ConsoleColor]::DarkBlue
        NoNewline       = $True
    }
    [Hashtable]$T__LoadSplat_Message = @{
        Object          = "$T__Message$(' ' * [Math]::Max(0, $Host.UI.RawUI.BufferSize.Width - $T__Message.Length - $T__SessionStr.Length - $T__GameMode.Length))"
        ForegroundColor = [ConsoleColor]::White
        BackgroundColor = [ConsoleColor]::DarkBlue
        NoNewline       = $True
    }
    [Hashtable]$T__LoadSplat_Target = @{
        Object          = $T__GameMode
        ForegroundColor = [ConsoleColor]::DarkGray
        BackgroundColor = [ConsoleColor]::DarkBlue
        NoNewline       = $True
    }

    Try {[Console]::CursorVisible = $False} Catch {}

    Write-Host @T__LoadSplat_Session
    Write-Host @T__LoadSplat_Message
    Write-Host @T__LoadSplat_Target
    Write-Host -NoNewline "`n`n$($T__Tab * 3)Loading functions... "

    [Diagnostics.Stopwatch]$T__StepTimer = [Diagnostics.Stopwatch]::StartNew()

    Remove-Variable T__Message, T__SessionStr, T__GameMode, T__LoadSplat*, _Game -EA 0
}
#endregion


Function Sync-Ets2ModRepo {
    [CmdletBinding()]

    Param ([String]$Updated)

    #region Limit-Range
    Function Limit-Range {
        [CmdletBinding()]
        [OutputType([Double])]

        Param (
            [Parameter(Mandatory, Position = 0)][Double]$Value,
            [Parameter(Mandatory, Position = 1)][Double]$Min,
            [Parameter(Mandatory, Position = 2)][Double]$Max
        )

        # Swap Min and Max if they are in the wrong order (Nin greater than Max)
        If ($Min -gt $Max) {$Min, $Max = $Max, $Min}

        If ($Global:ClampAvailable) {Return [Math]::Clamp($Value, $Min, $Max)}
        Else                        {Return [Math]::Min([Math]::Max($Value, $Min), $Max)}

        Write-Log ERROR "Invalid range: Maximum value ($Max) cannot be less than the Minimum value ($Min)."
        Throw 'Invalid range'
    }
    #endregion

    #region Invoke-Beep
    Function Invoke-Beep {
        [CmdletBinding()]
        [OutputType([Void])]

        Param ([UInt16]$Frequency = 1000, [UInt16]$Duration = 150)

        # [Console]::Beep is unsupported outside Windows - the terminal bell (BEL) is the closest equivalent
        If ($IsWindows) {[Console]::Beep($Frequency, $Duration)}
        Else            {[Console]::Write("`a")}
    }
    #endregion

    #region Remove-UnknownColors
    Function Remove-UnknownColors {
        [CmdletBinding()]
        [OutputType([Void])]

        Param ([Parameter(Mandatory, Position = 0)][Hashtable]$Splat)

        # Linux terminals report their default colors as -1 (unknown). Dropping the key keeps the terminal's own color.
        ForEach ($Key in 'ForegroundColor', 'BackgroundColor') {
            If ($Splat.ContainsKey($Key) -And ![Enum]::IsDefined([ConsoleColor], [Int]$Splat[$Key])) {$Splat.Remove($Key)}
        }
    }
    #endregion

    #region Clear-InputBuffer
    Function Clear-InputBuffer {
        [CmdletBinding()]
        [OutputType([Void])]

        Param ()

        Try {
            If ($IsWindows) {[Void][ConsoleHelper]::FlushConsoleInputBuffer([ConsoleHelper]::GetStdHandle([ConsoleHelper]::STD_INPUT_HANDLE))}
            Else            {While ([Console]::KeyAvailable) {[Void][Console]::ReadKey($True)}}
        }
        Catch {Write-Log WARN "Failed to flush the console input buffer: $($_.Exception.Message)"}
    }
    #endregion

    #region Test-GameRunning
    Function Test-GameRunning {
        [CmdletBinding()]
        [OutputType([Bool])]

        Param ()

        # Wine/Proton processes are listed with their '.exe' extension
        [String[]]$ProcessNames = (Get-Process -ErrorAction SilentlyContinue).Name -Replace '\.exe$', ''

        Return $ProcessNames -Contains $Global:GameProcess
    }
    #endregion

    #region Open-External
    Function Open-External {
        [CmdletBinding()]
        [OutputType([Void])]

        Param ([Parameter(Mandatory, Position = 0)][String]$Target)

        If ($IsWindows) {
            If ([IO.File]::Exists($Target)) {Invoke-Item $Target}
            Else                            {Start-Process $Target}
            Return
        }

        [Collections.Generic.List[String[]]]$Launchers = [Collections.Generic.List[String[]]]::New()

        If ($Target -Match '^steam://') {
            $Launchers.Add(@('steam'))
            If ([IO.Directory]::Exists("$HOME/.var/app/com.valvesoftware.Steam")) {$Launchers.Add(@('flatpak', 'run', 'com.valvesoftware.Steam'))}
        }
        $Launchers.Add(@('xdg-open'))
        $Launchers.Add(@('gio', 'open'))

        ForEach ($Launcher in $Launchers) {
            [Management.Automation.ApplicationInfo]$Command = Get-Command $Launcher[0] -CommandType Application -ErrorAction SilentlyContinue | Select-Object -First 1
            If (!$Command) {Continue}

            Try {
                # Detached background launch with the launcher's output discarded (Start-Process refuses identical stdout/stderr redirect targets)
                [String[]]$LauncherArgs = @($Launcher | Select-Object -Skip 1) + $Target
                & /bin/sh -c '"$@" >/dev/null 2>&1 &' sh $Command.Source $LauncherArgs
                Write-Log INFO "Opened '$Target' using '$($Launcher -Join ' ')'."
                Return
            }
            Catch {Write-Log WARN "Failed to open '$Target' using '$($Launcher -Join ' ')': $($_.Exception.Message)"}
        }
        Write-Log WARN "No application available to open '$Target'."
    }
    #endregion

    #region Show-MessageBox
    Function Show-MessageBox {
        [CmdletBinding()]
        [OutputType([Void])]

        Param (
            [Parameter(Mandatory, Position = 0)][String]$Text,
            [Parameter(Mandatory, Position = 1)][String]$Title,
            [ValidateSet('Information', 'Error')][String]$Icon = 'Information'
        )

        If ($IsWindows) {
            [Void][Windows.MessageBox]::Show($Text, $Title, 0, (64, 16)[$Icon -eq 'Error'])
            Return
        }

        Write-Host
        Write-Host -ForegroundColor (('Green', 'Red')[$Icon -eq 'Error']) "[ $Title ]"
        Write-Host $Text
        [Void](Read-KeyPress 'Press any key to continue...' -Clear)
        Clear-Host
    }
    #endregion

    #region Find-LinuxSteamRoot
    Function Find-LinuxSteamRoot {
        [CmdletBinding()]
        [OutputType([IO.DirectoryInfo])]

        Param ()

        [String]$DataHome = ($Env:XDG_DATA_HOME, "$HOME/.local/share")[[String]::IsNullOrWhiteSpace($Env:XDG_DATA_HOME)]
        [String[]]$Candidates = @(
            "$HOME/.steam/steam",
            "$HOME/.steam/root",
            "$DataHome/Steam",
            "$HOME/.steam/debian-installation",
            "$HOME/.var/app/com.valvesoftware.Steam/.local/share/Steam",
            "$HOME/.var/app/com.valvesoftware.Steam/.steam/steam",
            "$HOME/snap/steam/common/.local/share/Steam"
        )

        # Prefer a full installation (library data + login data) over a bare directory
        ForEach ($Candidate in $Candidates) {
            If ([IO.Directory]::Exists("$Candidate/steamapps") -And [IO.File]::Exists("$Candidate/config/loginusers.vdf")) {Return [IO.DirectoryInfo]$Candidate}
        }
        ForEach ($Candidate in $Candidates) {
            If ([IO.Directory]::Exists("$Candidate/steamapps")) {Return [IO.DirectoryInfo]$Candidate}
        }
    }
    #endregion

    #region Get-GameUserDirectory
    Function Get-GameUserDirectory {
        [CmdletBinding()]
        [OutputType([String])]

        Param (
            [Parameter(Mandatory, Position = 0)][String]$GameName,
            [Parameter(Mandatory, Position = 1)][UInt32]$AppId
        )

        If ($IsWindows) {Return [IO.Path]::Combine([Environment]::GetFolderPath('MyDocuments'), $GameName)}

        [String]$DataHome = ($Env:XDG_DATA_HOME, "$HOME/.local/share")[[String]::IsNullOrWhiteSpace($Env:XDG_DATA_HOME)]
        [Collections.Generic.List[String]]$Candidates = [Collections.Generic.List[String]]::New()

        # The script is already located in the game's mod directory
        If ($PSScriptRoot -And [IO.Path]::GetFileName($PSScriptRoot) -eq 'mod') {
            [String]$ScriptParent = [IO.Path]::GetDirectoryName($PSScriptRoot)
            If ([IO.Path]::GetFileName($ScriptParent) -eq $GameName) {$Candidates.Add($ScriptParent)}
        }

        # Native Linux build
        $Candidates.Add("$DataHome/$GameName")

        # Windows build running through Proton: user data lives in the Wine prefix
        [IO.DirectoryInfo]$SteamRoot = Find-LinuxSteamRoot
        If ($SteamRoot) {
            [Collections.Generic.List[String]]$Libraries = [Collections.Generic.List[String]]::New()
            $Libraries.Add($SteamRoot.FullName)
            If ([IO.File]::Exists("$($SteamRoot.FullName)/steamapps/libraryfolders.vdf")) {
                ForEach ($Line in [IO.File]::ReadLines("$($SteamRoot.FullName)/steamapps/libraryfolders.vdf")) {
                    If ($Line -Match '^\s*"path"\s+"(?<Path>.+)"\s*$') {$Libraries.Add(($Matches.Path -Replace '\\\\', '/'))}
                }
            }
            ForEach ($Library in $Libraries) {$Candidates.Add("$Library/steamapps/compatdata/$AppId/pfx/drive_c/users/steamuser/Documents/$GameName")}
        }

        ForEach ($Candidate in $Candidates) {If ([IO.Directory]::Exists($Candidate)) {Return $Candidate}}

        Return $Candidates[0]
    }
    #endregion

    #region Test-AnsiSupport
    Function Test-AnsiSupport {

        Write-Log INFO 'Received ANSI support test request.'

        If ($PSStyle -And $PSStyle.OutputRendering -eq 'Ansi') {
            Write-Log INFO 'ANSI support detected via $PSStyle.OutputRendering.'
            Return $True
        }
        If (!$Host.UI) {
            Write-Log ERROR 'Host.UI is unavailable. ANSI unsupported.'
            Return $False
        }

        If ($Host.UI.PSObject.Properties.Name.Contains('SupportsVirtualTerminal') -And $Host.UI.SupportsVirtualTerminal) {
            Write-Log INFO 'ANSI support detected via Host.UI.SupportsVirtualTerminal.'
            Return $True
        }

        Switch -Regex ($Host.Name) {
            '(Visual Studio Code)|(ConsoleHost)' {
                Write-Log INFO "Supported VSCode host or ConsoleHost '$($Host.Name)' detected. Confirming environment variables."
                If (!$IsWindows -And $Env:TERM -And $Env:TERM -ne 'dumb') {Write-Log INFO "ANSI support assumed via TERM environment variable '$Env:TERM' on a non-Windows host."; Return $True}
                If ($Env:WT_Session)          {Write-Log INFO 'ANSI support confirmed via WT_Session environment variable.';            Return $True}
                If ($Env:TERM -Match 'xterm') {Write-Log INFO "ANSI support confirmed via TERM environment variable matching 'xterm.'"; Return $True}
                If ($Env:COLORTERM)           {Write-Log INFO 'ANSI support confirmed via COLORTERM environment variable.';             Return $True}
                If ($Env:ANSICON)             {Write-Log INFO 'ANSI support confirmed via ANSICON environment variable.';               Return $True}
                If ($env:ConEmuANSI -eq 'ON') {Write-Log INFO 'ANSI support confirmed via ConEmuANSI environment variable set to ON.';  Return $True}

                Write-Log ERROR 'No environment variables indicate ANSI support. Assuming ANSI unsupported.'
                Return $False
            }
            Default {
                Write-Log ERROR "Unknown PSHost '$($Host.Name)'. Assuming ANSI unsupported."
                Return $False
            }
        }
        Write-Log ERROR 'ANSI unsupported.'
        Return $False
    }
    #endregion

    #region Resolve-Ansi
    Function Resolve-Ansi {
        Param ([String]$Name)

        If ([String]::IsNullOrWhiteSpace($Name)) {Return}
        If ($Name[0] -eq '/')                    {Return '[0m'}

        [String]$Value = $Null

        If ($Script:Ansi__Alias.TryGetValue($Name, [Ref]$Value)) {$Name = $Value}
        If ($Script:Ansi__Map.TryGetValue($Name, [Ref]$Value))   {Return $Value}
    }
    #endregion

    #region Initialize-Ansi
    Function Initialize-Ansi {
        Param ([Switch]$Force)

        Write-Log INFO "Received ANSI subsystem init request$(('', ' (-Force)')[$Force.IsPresent])."

        If ($Script:Ansi__Init) {
            If (!$Force.IsPresent) {
                Write-Log INFO 'ANSI subsystem already initialized. Use -Force to force re-initialization.'
                Return
            }
            Write-Log INFO 'Forcing ANSI subsystem re-initialization.'

            Get-Variable -Name Ansi__* -Exclude Ansi__Incompatible -Scope Script -EA 0 | Remove-Variable -Scope Script -Force -EA 0

            Write-Log INFO 'Cleared existing ANSI subsystem.'
        }

        Write-Log INFO 'Checking ANSI support.'
        $Script:Ansi__Incompatible = !(Test-AnsiSupport)
        If ($Script:Ansi__Incompatible) {Throw 'ANSI formatting is not supported'}

        [StringComparer]$StrComp = [StringComparer]::OrdinalIgnoreCase

        Write-Log INFO 'Initializing ANSI sequence maps.'

        [Collections.Generic.Dictionary[String, String]]$AliasMap = [Collections.Generic.Dictionary[String, String]]::New(21, $StrComp)
        [Collections.Generic.Dictionary[String, String]]$SpecMap  = [Collections.Generic.Dictionary[String, String]]::New(6,  $StrComp)
        [Collections.Generic.Dictionary[String, String]]$BgMap    = [Collections.Generic.Dictionary[String, String]]::New(8,  $StrComp)
        [Collections.Generic.Dictionary[String, String]]$FgMap    = [Collections.Generic.Dictionary[String, String]]::New(16, $StrComp)

        $AliasMap.Add('DRed',     'DarkRed')
        $AliasMap.Add('DGreen',   'DarkGreen')
        $AliasMap.Add('DYellow',  'DarkYellow')
        $AliasMap.Add('DBlue',    'DarkBlue')
        $AliasMap.Add('DMagenta', 'DarkMagenta')
        $AliasMap.Add('DCyan',    'DarkCyan')
        $AliasMap.Add('DGray',    'DarkGray')
        $AliasMap.Add('BBlk',     'BgBlack')
        $AliasMap.Add('BRed',     'BgRed')
        $AliasMap.Add('BGrn',     'BgGreen')
        $AliasMap.Add('BYlo',     'BgYellow')
        $AliasMap.Add('BBlu',     'BgBlue')
        $AliasMap.Add('BMgt',     'BgMagenta')
        $AliasMap.Add('BCya',     'BgCyan')
        $AliasMap.Add('BWht',     'BgWhite')
        $AliasMap.Add('Cls',      'ClearScreen')
        $AliasMap.Add('Cle',      'ClearEnd')
        $AliasMap.Add('U',        'Underline')
        $AliasMap.Add('I',        'Invert')
        $AliasMap.Add('F',        'Blink')
        $AliasMap.Add('R',        'Reset')
        $AliasMap.Add('B',        'Bold')

        $SpecMap.Add('Reset',       '[0m')
        $SpecMap.Add('Invert',      '[7m')
        $SpecMap.Add('Bold',        '[1m')
        $SpecMap.Add('Underline',   '[4m')
        $SpecMap.Add('Blink',       '[5m')
        $SpecMap.Add('BrightBg',    '[5m')
        $SpecMap.Add('ClearEnd',    '[K')
        $SpecMap.Add('ClearScreen', '[2J')
        
        $BgMap.Add('BgBlack',   '[40m')
        $BgMap.Add('BgRed',     '[41m')
        $BgMap.Add('BgGreen',   '[42m')
        $BgMap.Add('BgYellow',  '[43m')
        $BgMap.Add('BgBlue',    '[44m')
        $BgMap.Add('BgMagenta', '[45m')
        $BgMap.Add('BgCyan',    '[46m')
        $BgMap.Add('BgWhite',   '[47m')

        $FgMap.Add('Black',       '[30m')
        $FgMap.Add('DarkRed',     '[31m')
        $FgMap.Add('DarkGreen',   '[32m')
        $FgMap.Add('DarkYellow',  '[33m')
        $FgMap.Add('DarkBlue',    '[34m')
        $FgMap.Add('DarkMagenta', '[35m')
        $FgMap.Add('DarkCyan',    '[36m')
        $FgMap.Add('Gray',        '[37m')
        $FgMap.Add('DarkGray',    '[1;30m')
        $FgMap.Add('Red',         '[1;31m')
        $FgMap.Add('Green',       '[1;32m')
        $FgMap.Add('Yellow',      '[1;33m')
        $FgMap.Add('Blue',        '[1;34m')
        $FgMap.Add('Magenta',     '[1;35m')
        $FgMap.Add('Cyan',        '[1;36m')
        $FgMap.Add('White',       '[1;37m')

        [Collections.Generic.Dictionary[String, String]]$Map = [Collections.Generic.Dictionary[String, String]]::New($SpecMap.Count + $FgMap.Count + $BgMap.Count, $StrComp)
        ForEach ($Entry in $SpecMap.GetEnumerator()) {$Map[$Entry.Key] = $Entry.Value}
        ForEach ($Entry in $FgMap.GetEnumerator())   {$Map[$Entry.Key] = $Entry.Value}
        ForEach ($Entry in $BgMap.GetEnumerator())   {$Map[$Entry.Key] = $Entry.Value}

        Write-Log INFO 'Compiling ANSI regex patterns and replacers.'
        
        # RegexOptions:
        # 512 = CultureInvariant; 8 = ExplicitCapture; 4 = Compiled
        [Regex]       $Script:Ansi__Pattern  = [Regex]::New('(?<X>\\)?<(?<Tag>/?[A-Za-z][A-Za-z_]*?)>', 524) # 524 = 512 -bor 8 -bor 4 // CultureInvariant + ExplicitCapture + Compiled
        [Regex]       $Script:Ansi__StripCsi = [Regex]::New('\e\[[\d;?]*[ -/]* [@-~]', 524)                  # 524 = 512 -bor 8 -bor 4 // CultureInvariant + ExplicitCapture + Compiled
        [ScriptBlock] $Script:Ansi__Replacer = {
            Param ($Match)
            If ($Match.Groups['X'].Success) {Return $Match.Value.Substring(1)}
            $Seq = Resolve-Ansi $Match.Groups['Tag'].Value
            If ($Seq) {Return "`e$Seq"}
            Return $Match.Value
        }
        [ScriptBlock] $Script:Ansi__StripReplacer = {
            Param ($Match)
            If ($Match.Groups['X'].Success) {Return $Match.Value.Substring(1)}
            Return ''
        }

        [Collections.Generic.Dictionary[String, String]]$Script:Ansi__Alias = $AliasMap
        [Collections.Generic.Dictionary[String, String]]$Script:Ansi__Map   = $Map

        [Bool]$Script:Ansi__Init = $True

        Write-Log INFO 'ANSI subsystem initialized successfully.'
    }
    #endregion

    #region Write-Ansi
    Function Write-Ansi {
        [CmdletBinding(DefaultParameterSetName = 'Default')]
        [OutputType([Void], [String])]

        Param (
            [Parameter(Mandatory, Position = 0)]
            [AllowEmptyString()]
            [Alias('Text')]
            [String[]]$String,

            [Parameter(Position = 1)]
            [Byte]$Indent = 0,

            [Parameter(Mandatory, ParameterSetName = 'PassThru')]
            [Switch]$PassThru,

            [Parameter(ParameterSetName = 'Default')]
            [Switch]$NoNewline,

            [Parameter(ParameterSetName = 'Default')]
            [Switch]$NoConsole,

            [Switch]$NoReset
        )

        If (!$Script:Ansi__Init -And !$Script:Ansi__Incompatible) {
            Write-Log INFO 'ANSI subsystem is not initialized. Initializing.'
            Initialize-Ansi
        }
        ElseIf ($Script:Ansi__Incompatible) {
            [String]$String = $String -Join "`n"
            If ($PSCmdlet.ParameterSetName -eq 'Default') {
                If (!$NoNewline.IsPresent) {$String += "`n"}
                If ($NoConsole.IsPresent)  {Write-Host -NoNewline -Object $String}
                Else                       {[Console]::Write($String)}
                Return
            }
            Else {Return $String}
        }

        [String]$Pfx = ' ' * $Indent
        [String]$Raw = $Pfx + ($String -Join "`n$Pfx")

        If ($Raw.IndexOf('<') -ge 0) {[String]$OutString = $Script:Ansi__Pattern.Replace($Raw, $Script:Ansi__Replacer)}
        Else                         {[String]$OutString = $Raw}

        If (!$NoReset.IsPresent) {$OutString += "`e[0m"}

        If ($PSCmdlet.ParameterSetName -eq 'Default') {

            If (!$NoNewline.IsPresent) {$OutString += "`n"}
            If ($NoConsole.IsPresent)  {Write-Host -NoNewline -Object $OutString}
            Else                       {[Console]::Write($OutString)}
        }
        Else {
            [String]$Plain = $Script:Ansi__Pattern.Replace($Raw, $Script:Ansi__StripReplacer)
            Return $Script:Ansi__StripCsi.Replace($Plain, '')
        }
    }
    #endregion

    #region Write-HostX
    Function Write-HostX {
        [CmdletBinding()]
        [OutputType([Void])]

        Param (
            [Parameter(Mandatory, Position = 0)][ValidateScript({$_ -ge 0 -And $_ -le [Console]::BufferWidth})][UInt16]$X,
            [Parameter(Mandatory, Position = 1, ValueFromRemainingArguments)][String]$InputString,
            [ConsoleColor]$Color,
            [Switch]$Newline
        )

        [UInt16]$BufferWidth = [Console]::BufferWidth
        [UInt16]$InputLimit  = $BufferWidth - $X

        [String]$Plain = $Script:Ansi__Pattern.Replace($InputString, $Script:Ansi__StripReplacer)
        $Plain         = $Script:Ansi__StripCsi.Replace($Plain, '')
        # Prevent screen buffer overflows (line wrapping breaks the layout)
        If ($Plain.Length -ge $InputLimit) {$Plain = ($Plain.Substring(0, $InputLimit - 5) + '[...]')}

        [UInt16]$InputLength = $InputString.Length
        [Int]$RawPadLength   = $InputLimit - $InputLength
        [UInt16]$PadLength   = Limit-Range $RawPadLength 0 $BufferWidth

        If ($Color) {
            Write-Log WARN 'Write-HostX -Color is deprecated. Use Write-Ansi instead.'
            $InputString = "`e{0}$InputString" -f $Script:Ansi__Map[$Color.ToString()]
        }

        [Hashtable]$WaSplat = @{
            String    = $InputString + ' ' * $PadLength
            NoNewline = !$Newline.IsPresent
        }
        
        [Console]::SetCursorPosition($X, [Console]::CursorTop)
        Write-Ansi @WaSplat
    }
    #endregion

    #region Read-HostX
    Function Read-HostX {
        [CmdletBinding()]
        [OutputType([String])]

        Param ([Parameter(Position = 0)][String]$Prompt)

        Clear-InputBuffer
        Write-Log INFO 'Flushed input buffer.'

        [Console]::CursorVisible = $True

        Write-Log INFO 'Awaiting user input...'
        [String]$UserInput = If ($Prompt) {Read-Host $Prompt} Else {Read-Host}

        Write-Log INFO "User input received: '$UserInput'"
        
        [Console]::CursorVisible = $False

        Return $UserInput
    }
    #endregion

    #region Variable Protections
    Function Protect-Variables      {If ($GLOBAL:PROTECTED) {Throw 'The object is already initialized'} Else {[String[]]$GLOBAL:PROTECTED = (Get-Variable).Name + 'PROTECTED'}}
    Function Update-ProtectedVars   {If ($GLOBAL:PROTECTED) {Add-ProtectedVars (Get-UnprotectedVars)}}
    Function Get-UnprotectedVars    {If ($GLOBAL:PROTECTED) {Return [String[]](Get-Variable -Exclude $GLOBAL:PROTECTED).Name}}
    Function Remove-UnprotectedVars {If ($GLOBAL:PROTECTED) {Switch (Get-UnprotectedVars) {$Null {Return} Default {Remove-Variable $_ -EA 0}}}}
    Function Unprotect-Variables    {If ($GLOBAL:PROTECTED) {Remove-Variable PROTECTED -Scope Global}}
    Function Add-ProtectedVars      {
        [CmdletBinding()]

        Param ([Parameter(ValueFromPipeline)][String[]]$InputObject)

        If ($InputObject -And $GLOBAL:PROTECTED) {$GLOBAL:PROTECTED += $InputObject}
        $GLOBAL:PROTECTED = Select-Object -InputObject $GLOBAL:PROTECTED -Unique
    }
    #endregion

    #region Get-FileContent
    Function Get-FileContent {
        [CmdletBinding(DefaultParameterSetName = 'Path')]
        [OutputType([String[]], [String], [Byte[]])]

        Param (
            [Parameter(Mandatory, ParameterSetName = 'Bytes')][Collections.Generic.List[Byte]]$FromBytes,
            [Parameter(Mandatory, Position = 0, ParameterSetName = 'Path')][IO.FileInfo]$Path,
            [Parameter(ParameterSetName = 'Path')][UInt64]$Offset = 0,
            [Parameter(ParameterSetName = 'Path')][UInt64]$Count = 0,
            [Parameter(ParameterSetName = 'Path')][Switch]$UseGc,
            [Parameter(ParameterSetName = 'Path')][Text.Encoding]$Encoding,
            [Switch]$Raw, [Switch]$AsByteArray, [Switch]$NoLog, [Switch]$PreserveLineEndings
        )

        If (!$NoLog.IsPresent) {
            Switch ($PSCmdlet.ParameterSetName) {
                'Path'  {Write-Log INFO "Received file content request for '$Path' (Length: $($Path.Length))."; Break}
                'Bytes' {Write-Log INFO 'Received byte array content request.'; Break}
            }
        }

        If ($Raw.IsPresent -And $AsByteArray.IsPresent -And !$NoLog.IsPresent) {Write-Log WARN 'Both -Raw and -AsByteArray switches are present. -Raw will be ignored.'}
        [Byte[]]$Bytes = Switch ($PSCmdlet.ParameterSetName) {
            'Path' {
                If (!$Path.Exists) {If (!$NoLog.IsPresent) {Write-Log WARN "File '$($Path.Name)' not found. Returning null."} Return}
                [Collections.Generic.List[Byte]]$FileBytes = [Collections.Generic.List[Byte]]::New($Path.Length)
                Try {
                    If ($UseGc.IsPresent) {
                        If (!$NoLog.IsPresent) {Write-Log INFO '-UseGc: Forcing file reader fallback to Get-Content.'}
                        [String]$Source = "Get-Content Raw ByteStream `"$($Path.Name)`""
                        Throw 'UseGc'
                    }
                    
                    [String]$Source = "ReadAllBytes `"$($Path.Name)`""
                    $Offset         = [Math]::Min($Offset, $Path.Length - 1)
                    $Count          = ($Count, ($Path.Length - $Offset))[$Count -eq 0]

                    If ($Offset -le 3) {
                        If (!$NoLog.IsPresent -And $Offset -ne 0) {Write-Log INFO "Offset is within in the BOM range. Overriding Offset and Count values. (Offset: $Offset > 0; Count: $Count > $($Count + $Offset))"}
                        $Count += $Offset
                        $Offset = 0
                    }
                    # TODO: Refactor this - Lots of unnecessary code since dropping FileStream in favor of ReadAllBytes
                    If (!$NoLog.IsPresent) {Write-Log INFO "Reading '$($Path.Length)' bytes from '$($Path.Name)' ReadAllBytes."}
                    $FileBytes = [IO.File]::ReadAllBytes($Path)

                    If (!$NoLog.IsPresent) {Write-Log INFO "Successfully read $($FileBytes.Count)/$($Path.Length) bytes"}
                    
                    If ($Offset -ne 0 -Or $Count -ne $Path.Length) {
                        [Byte[]]$Buffer = $FileBytes.GetRange($Offset, $Count)
                        If (!$NoLog.IsPresent) {Write-Log INFO "Adjusted buffer range: Offset=$Offset; Count=$Count."}
                    }
                    Else {[Byte[]]$Buffer = $FileBytes}
                }
                Catch {
                    [String]$Source = "Gc -AsByteStream `"$($Path.Name)`""
                    If ($_.Exception.Message -ne 'UseGc') {
                        If (!$NoLog.IsPresent) {
                            Write-Log ERROR "Failed to read '$($Path.Name)' bytes: $($_.Exception.Message)"
                            Write-Log INFO 'File reader fallback to Raw Get-Content ByteStream.'
                        }
                        $Source += ' (Fallback)'
                    }
                    Try {
                        If ($PSVersionTable.PSVersion.Major -lt 7) {
                            If (!$NoLog.IsPresent) {Write-Log ERROR "Failed to read '$($Path.Name)'. PowerShell $($PSVersionTable.PSVersion) does not support Get-Content ByteStream."}
                            Throw "'Get-Content -AsByteStream' not supported."
                        }

                        $FileBytes = Get-Content $Path -AsByteStream -Raw
                        If (!$NoLog.IsPresent) {Write-Log INFO "Successfully read '$($Path.Name)' Raw ByteStream."}

                        If ($Offset -ne 0 -Or $Count -ne $Path.Length) {
                            [Byte[]]$Buffer = $FileBytes.GetRange($Offset, $Count)
                            If (!$NoLog.IsPresent) {Write-Log INFO "Adjusted buffer range: Offset=$Offset; Count=$Count."}
                        }
                        Else {[Byte[]]$Buffer = $FileBytes}
                        Break
                    }
                    Catch {Throw $_}
                }
                Finally {$Buffer}
                Break
            }
            'Bytes' {
                If ($FromBytes.Count -lt 1) {If (!$NoLog.IsPresent) {Write-Log WARN 'No byte array provided. Returning null.'} Return}
                [String]$Source = 'Param -FromBytes <Byte[]>'
                $FromBytes
                Break
            }
        }

        If ($PSBoundParameters.ContainsKey('Encoding')) {If (!$NoLog.IsPresent) {Write-Log INFO "Using user-specified encoding: '$($Encoding.EncodingName)'."}}
        Else {
            Try {
                [PSCustomObject]$EncodingInfo = Get-FileEncoding -Bytes $Bytes
                If ($EncodingInfo.Confidence -eq 'Low') {
                    [Text.Encoding]$Encoding = [Text.UTF8Encoding]::New($False)
                    If (!$NoLog.IsPresent) {Write-Log WARN "Low confidence in detected encoding for '$Source'. Defaulting to UTF-8."}
                }
                Else {
                    [Text.Encoding]$Encoding = $EncodingInfo.Encoding
                    If (!$NoLog.IsPresent) {Write-Log INFO "Detected $Source encoding: '$($EncodingInfo.EncodingName)' (Confidence: $($EncodingInfo.Confidence))."}
                }
            }
            Catch {
                [Text.Encoding]$Encoding = [Text.UTF8Encoding]::New($False)
                If (!$NoLog.IsPresent) {Write-Log ERROR "Failed to detect encoding for '$Source': $($_.Exception.Message). Defaulting to UTF-8."}
            }
        }

        [String]$Content = $Encoding.GetString($Bytes)
        If (!$NoLog.IsPresent) {Write-Log INFO "Decoded byte array to '$($Encoding.EncodingName)' string (Code Page: $($Encoding.CodePage))."}

        If (!$PreserveLineEndings.IsPresent -And !$AsByteArray.IsPresent -And !$Raw.IsPresent) {
            #FIXME: ReplaceLineEndings not working as expected - Forcing regex replacement for now
            #$Content = $Content.ReplaceLineEndings([Char]10)
            $Content = [Regex]::Replace($Content, $Global:RxLineEndings, "`n")
            If (!$NoLog.IsPresent) {Write-Log INFO "Normalized line endings to '\n' (LF / Line Feed)."}
        }
        ElseIf (!$PreserveLineEndings.IsPresent -And !$NoLog.IsPresent) {Write-Log INFO 'Line endings not normalized due to Raw/AsByteArray output mode.'}
        ElseIf (!$NoLog.IsPresent) {Write-Log INFO 'PreserveLineEndings switch present. Preserved line endings.'}

        If (!$NoLog.IsPresent) {Write-Log INFO "$($Bytes.Count) bytes read from '$Source'."}

        If ($AsByteArray.IsPresent) {
            [Byte[]]$OutBytes = $Encoding.GetBytes($Content)
            If (!$NoLog.IsPresent) {Write-Log INFO "Converted content to specified output type (Byte[])."}
            Return $OutBytes
        }
        If ($Raw.IsPresent) {
            If (!$NoLog.IsPresent) {Write-Log INFO "Skipped content conversion because raw output is specified (String)."}
            Return [String]$Content
        }
        #Else                        {Return [String[]]($Content.ReplaceLineEndings([Char]10) -Split '\n')}
        Else {
            [String[]]$OutContent = [Regex]::Replace($Content, $Global:RxLineEndings, "`n") -Split '\n'
            If (!$NoLog.IsPresent) {Write-Log INFO "Converted content to default output type (String[])."}
            Return $OutContent
        }
    }
    #endregion

    #region Set-Utf8Content
    Function Set-Utf8Content {
        [CmdletBinding()]
        [OutputType([Void])]

        Param (
            [Parameter(Mandatory, Position = 0)][IO.FileInfo]$Path,
            [Parameter(Position = 1)][Collections.Generic.List[String]]$String,
            [Switch]$Append, [Switch]$NoNewline, [Switch]$PassThru, [Switch]$NoLog
        )

        [Text.UTF8Encoding]$Utf8 = [Text.UTF8Encoding]::New($False)

        If (!$NoLog.IsPresent) {Write-Log INFO "Received data write request of approx. $($Utf8.GetBytes(($String -Join '')).Count) bytes for '$Path'."}
        
        [String]$JoinedString = $String -Join "`n"
        If (!$NoNewline.IsPresent) {$JoinedString += "`n"}
        
        #FIXME: ReplaceLineEndings not working as expected - Forcing regex replacement for now
        #[Byte[]]$Bytes = $Utf8.GetBytes($JoinedString.ReplaceLineEndings([Char]10))
        [Byte[]]$Bytes = $Utf8.GetBytes([Regex]::Replace($JoinedString, $Global:RxLineEndings, "`n"))
        
        If ($Append.IsPresent) {[IO.File]::AppendAllText($Path, $Utf8.GetString($Bytes), $Utf8)}
        Else                   {[IO.File]::WriteAllBytes($Path, $Bytes)}
        
        If (!$NoLog.IsPresent)   {Write-Log INFO "$($Bytes.Count) bytes written to '$($Path.Name)'."}
        If ($PassThru.IsPresent) {Return $Bytes}
    }
    #endregion

    #region Format-AndExportErrorData
    Function Format-AndExportErrorData {
        [CmdletBinding()]
        [OutputType([String])]

        Param ([Parameter(Mandatory)][Management.Automation.ErrorRecord]$Exception)

        [String]$Timestamp = [DateTime]::Now.ToString('yyyy.MM.dd HH:mm:ss.fff')
        [String]$Message   = $Exception.Exception.Message
        [String]$Details   = $Exception.ErrorDetails.Message
        [String[]]$LogData = @(
            "[$Timestamp] FATAL ERROR",
            "$($Exception.InvocationInfo.PositionMessage)",
            "$($Exception.PSObject.Properties.Value -Join "`n")",
            "$('-' * 100)"
        )
        If ($Global:SessionLog) {Set-Utf8Content $Global:SessionLog $LogData -Append -NoLog}

        Return ($Details, $Message)[$Message.Length -gt $Details.Length]
    }
    #endregion

    #region Get-FileEncoding
    Function Get-FileEncoding { # FIXME: Slow asf
        [CmdletBinding()]
        [OutputType([PSCustomObject], [Void])]

        Param (
            [Parameter(Mandatory, Position = 0, ParameterSetName = 'Path')]
            [ValidateScript({$_.Exists})]
            [IO.FileInfo]$Path,

            [Parameter(Mandatory, Position = 0, ParameterSetName = 'Bytes')]
            [Byte[]]$Bytes,
            
            [Parameter(Position = 1)]
            [UInt32]$SampleSize = 50KB
        )

        #region +Test-ValidUtf8
        Function Test-ValidUtf8 {
            [OutputType([Bool])]

            Param ([Byte[]]$Data)

            # UTF-8 (No BOM, ThrowOnInvalidBytes)
            [Text.UTF8Encoding]$Utf8Strict = [Text.UTF8Encoding]::New($False, $True)

            Try {
                [Void]$Utf8Strict.GetString($Data)
                Write-Log INFO 'Byte array is valid UTF-8.'
                Return $True
            }
            Catch {
                Write-Log INFO 'Byte array is not valid UTF-8.'
                Return $False
            }
        }
        #endregion

        #region +Get-AsciiRatio
        Function Get-AsciiRatio {
            [OutputType([Double])]

            Param ([Byte[]]$Data)

            If ($Data.Count -eq 0) {
                Write-Log INFO 'Byte array is empty. Returning ASCII ratio of 1.0.'
                Return 1.0
            }
            [Double]$Ratio = ($Data | Where-Object {$_ -lt 128}).Count / $Data.Count
            Write-Log INFO "Byte array has ASCII ratio of $Ratio"

            Return $Ratio
        }
        #endregion

        #region +Test-BinaryLike
        Function Test-BinaryLike {
            [OutputType([Bool])]

            Param ([Byte[]]$Data)

            [UInt32]$Length = $Data.Count

            If ($Length -eq 0) {
                Write-Log INFO 'Byte array is empty. Returning False for BinaryLike test.'
                Return $False
            }
            
            [Double]$NullRatio = $Data.Where({$_ -eq 0}).Count / $Length
            [Double]$CtrlRatio = $Data.Where({$_ -lt 9 -Or ($_ -gt 13 -And $_ -lt 32)}).Count / $Length

            Write-Log INFO "Byte array has Null byte ratio of $NullRatio and Control character ratio of $CtrlRatio."

            Return ($NullRatio -ge 0.3 -Or $CtrlRatio -ge 0.3)
        }
        #endregion

        #region +Test-Utf16Pattern
        Function Test-Utf16Pattern {
            [OutputType([String])]

            Param ([Byte[]]$Data)

            [UInt32]$Length = $Data.Count

            If ($Length -lt 4) {
                Write-Log INFO 'Byte array is too short for UTF-16 pattern test. Returning $Null.'
                Return $Null
            }

            [UInt32]$EvenZero = 0
            [UInt32]$OddZero  = 0

            For ([UInt32]$Index = 0; $Index -lt $Length; $Index++) {
                If ($Data[$Index] -eq 0) {If ($Index % 2 -eq 0) {$EvenZero++} Else {$OddZero++}}
            }

            [UInt32]$Pairs = [Math]::Floor($Length / 2)
            If ($Pairs -eq 0) {
                Write-Log INFO 'Byte array has no pairs for UTF-16 pattern test. Returning $Null.'
                Return $Null
            }

            [Double]$EvenRatio = $EvenZero / $Pairs
            [Double]$OddRatio  = $OddZero  / $Pairs

            If ($EvenRatio -ge 0.4 -Or $OddRatio -ge 0.4) {
                If ($EvenRatio -gt $OddRatio) {
                    Write-Log INFO "Detected UTF-16 LE pattern in byte array (EvenRatio: $EvenRatio; OddRatio: $OddRatio)."
                    Return 'UTF-16 LE'
                }
                Else {
                    Write-Log INFO "Detected UTF-16 BE pattern in byte array (EvenRatio: $EvenRatio; OddRatio: $OddRatio)."
                    Return 'UTF-16 BE'
                }
            }
            Write-Log INFO 'No UTF-16 pattern detected in byte array.'
            Return $Null
        }
        #endregion
        
        #region +Test-Utf32Pattern
        Function Test-Utf32Pattern {
            [OutputType([String])]

            Param ([Byte[]]$Data)

            If ($Data.Count -lt 8) {
                Write-Log INFO 'Byte array is too short for UTF-32 pattern test. Returning $Null.'
                Return $Null
            }

            [UInt32]$Groups = [Math]::Floor($Data.Count / 4)
            If ($Groups -lt 2) {
                Write-Log INFO 'Byte array has insufficient groups for UTF-32 pattern test. Returning $Null.'
                Return $Null
            }

            [UInt32]$ZeroTriplets = 0

            For ([UInt32]$Group = 0; $Group -lt $Groups; $Group++) {

                [UInt32]$Index  = $Group * 4
                [UInt32]$Zeroes = 0

                If ($Data[$Index] -eq 0)     {$Zeroes++}
                If ($Data[$Index + 1] -eq 0) {$Zeroes++}
                If ($Data[$Index + 2] -eq 0) {$Zeroes++}
                If ($Data[$Index + 3] -eq 0) {$Zeroes++}
                If ($Zeroes -ge 3)           {$ZeroTriplets++}
            }
            If ($ZeroTriplets / $Groups -gt 0.25) {
                Write-Log INFO "Detected UTF-32 pattern in byte array (ZeroTriplets: $ZeroTriplets; Groups: $Groups)."
                Return 'UTF-32'
            }
            Write-Log INFO 'No UTF-32 pattern detected in byte array.'
            Return $Null
        }
        #endregion

        #region +Resolve-Bom
        Function Resolve-Bom {
            [OutputType([String])]

            Param ([Byte[]]$Data)

            [String]$HexString = ''
            [UInt32]$Length    = $Data.Count

            ForEach ($Byte in $Data[0..4]) {$HexString += ([UInt16]$Byte).ToString('X2')}

            If ($Length -ge 3 -And $HexString.StartsWith('2B2F76'))   {Write-Log INFO 'Detected UTF-7 BOM in byte array.'; Return 'UTF-7'}
            If ($Length -ge 3 -And $HexString.StartsWith('EFBBBF'))   {Write-Log INFO 'Detected UTF-8 BOM in byte array.'; Return 'UTF-8 BOM'}
            If ($Length -ge 2 -And $HexString.StartsWith('FFFE'))     {Write-Log INFO 'Detected UTF-16 LE BOM in byte array.'; Return 'UTF-16 LE BOM'}
            If ($Length -ge 2 -And $HexString.StartsWith('FEFF'))     {Write-Log INFO 'Detected UTF-16 BE BOM in byte array.'; Return 'UTF-16 BE BOM'}
            If ($Length -ge 4 -And $HexString.StartsWith('FFFE0000')) {Write-Log INFO 'Detected UTF-32 LE BOM in byte array.'; Return 'UTF-32 LE BOM'}
            If ($Length -ge 4 -And $HexString.StartsWith('0000FEFF')) {Write-Log INFO 'Detected UTF-32 BE BOM in byte array.'; Return 'UTF-32 BE BOM'}

            Write-Log INFO 'No BOM detected in byte array.'
            Return $Null
        }
        #endregion

        If ($PSCmdlet.ParameterSetName -eq 'Path') {
            [String]$PathName = $Path.Name
            Write-Log INFO "Received file encoding analysis request for '$PathName'."
        }
        Else {Write-Log INFO "Received encoding analysis request for byte array of length $($Bytes.Count)."}

        [Collections.Generic.Dictionary[String, Text.Encoding]]$EncodingMap = [Collections.Generic.Dictionary[String, Text.Encoding]]::New()
        $EncodingMap.Add('UTF-32 BE BOM', [Text.UTF32Encoding]::New($True, $True))
        $EncodingMap.Add('UTF-32 LE BOM', [Text.UTF32Encoding]::New($False, $True))
        $EncodingMap.Add('UTF-32 BE',     [Text.UTF32Encoding]::New($True, $False))
        $EncodingMap.Add('UTF-32 LE',     [Text.UTF32Encoding]::New($False, $False))
        $EncodingMap.Add('UTF-16 BE BOM', [Text.UnicodeEncoding]::New($False, $True))
        $EncodingMap.Add('UTF-16 LE BOM', [Text.UnicodeEncoding]::New($True, $True))
        $EncodingMap.Add('UTF-16 BE',     [Text.UnicodeEncoding]::New($False, $False))
        $EncodingMap.Add('UTF-16 LE',     [Text.UnicodeEncoding]::New($True, $False))
        $EncodingMap.Add('UTF-8 BOM',     [Text.UTF8Encoding]::New($True))
        $EncodingMap.Add('UTF-8',         [Text.UTF8Encoding]::New($False))
        $EncodingMap.Add('UTF-7',         [Text.UTF7Encoding]::New())
        $EncodingMap.Add('ASCII',         [Text.ASCIIEncoding]::New())
        $EncodingMap.Add('ANSI',          [Text.Encoding]::Default)

        If ($PSCmdlet.ParameterSetName -eq 'Bytes') {
            [Byte[]]$Buffer = If ($Bytes.Count -le $SampleSize) {$Bytes} Else {
                Write-Log INFO "Byte array length ($($Bytes.Count)) exceeds sample size $SampleSize. Truncating for analysis."
                $Bytes[0..($SampleSize - 1)]
            }
        }
        ElseIf (!$Path.Exists) {Write-Log WARN "File '$PathName' not found. Returning null."; Return} # ?? ValidateScript makes this redundant
        ElseIf ($Path.Length -eq 0) {
            Write-Log INFO "File '$PathName' is empty. Assuming 'ASCII' encoding with High confidence."
            Return [PSCustomObject]@{
                Path         = "$Path"
                EncodingName = 'ASCII'
                Encoding     = $EncodingMap['ASCII']
                Confidence   = 'High'
                Details      = 'Empty file.'
            }
        }
        Else {
            [IO.FileStream]$FileStream = [IO.File]::OpenRead($Path)
            Try {
                [UInt32]$BufferSize = [Math]::Min($SampleSize, [Int]$FileStream.Length)
                [Byte[]]$Buffer     = [Byte[]]::New($BufferSize)
                [Void]$FileStream.Read($Buffer, 0, $BufferSize)
                Write-Log INFO "Read byte array of $BufferSize from '$PathName' for encoding analysis."
            }
            Catch {
                Write-Log ERROR "Failed to read bytes from '$PathName' for encoding analysis: $($_.Exception.Message)"
                Throw $_
            }
            Finally {$FileStream.Dispose()}
        }
        
        [String]$Preamble = Resolve-Bom $Buffer
        If ($Preamble) {
            Write-Log INFO "Identified BOM signature in byte array. Assumed encoding: '$Preamble'; Confidence: High."
            Return [PSCustomObject]@{
                Path         = "$Path"
                EncodingName = $Preamble
                Encoding     = $EncodingMap[$Preamble]
                Confidence   = 'High'
                Details      = 'Identified BOM signature.'
            }
        }

        If (Test-BinaryLike $Buffer) {
            Write-Log INFO "Detected high number of NUL/control bytes in byte array. Assumed encoding: Unknown/Binary/Mixed; Confidence: Low."
            Return [PSCustomObject]@{
                Path         = "$Path"
                EncodingName = 'Unknown/Binary/Mixed'
                Encoding     = $Null
                Confidence   = 'Low'
                Details      = 'Detected high number of NUL/control bytes.'
            }
        }

        [String]$Utf32Guess = Test-Utf32Pattern $Buffer
        If ($Utf32Guess) {
            Write-Log INFO "Detected repeating 3-of-4 NUL-byte pattern in byte array. Assumed encoding: '$Utf32Guess'; Confidence: Medium."
            Return [PSCustomObject]@{
                Path         = "$Path"
                EncodingName = $Utf32Guess
                Encoding     = $EncodingMap[$Utf32Guess]
                Confidence   = 'Medium'
                Details      = 'Detected repeating 3-of-4 NUL-byte pattern indicating UTF-32 encoding.'
            }
        }

        [String]$Utf16Guess = Test-Utf16Pattern $Buffer
        If ($Utf16Guess) {
            Write-Log INFO "Detected every-other-byte NUL pattern in byte array. Assumed encoding: '$Utf16Guess'; Confidence: Medium."
            Return [PSCustomObject]@{
                Path         = "$Path"
                EncodingName = $Utf16Guess
                Encoding     = $EncodingMap[$Utf16Guess]
                Confidence   = 'Medium'
                Details      = 'Detected every-other-byte NUL pattern indicating UTF-16 encoding.'
            }
        }

        [Bool]$IsUtf8       = Test-ValidUtf8 $Buffer
        [Double]$AsciiRatio = Get-AsciiRatio $Buffer

        If ($IsUtf8) {
            If ($AsciiRatio -ge 1.0) {
                Write-Log INFO "All bytes < 0x80 in byte array. Assumed encoding: 'ASCII'; Confidence: High."
                Return [PSCustomObject]@{
                    Path         = "$Path"
                    EncodingName = 'ASCII'
                    Encoding     = $EncodingMap['ASCII']
                    Confidence   = 'High'
                    Details      = 'All bytes < 0x80; ASCII subset.'
                }
            }
            Else {
                Write-Log INFO "Successfully performed strict UTF-8 decoding of all byte sequences in byte array. Assumed encoding: 'UTF-8'; Confidence: Medium."
                Return [PSCustomObject]@{
                    Path         = "$Path"
                    EncodingName = 'UTF-8'
                    Encoding     = $EncodingMap['UTF-8']
                    Confidence   = 'Medium'
                    Details      = 'Passes strict UTF-8 decoding without errors.'
                }
            }
        }
        [Text.Encoding]$Ansi = $EncodingMap['ANSI']
        [Int]$CodePage       = $Ansi.CodePage
        [String]$Name        = $Ansi.EncodingName

        Write-Log INFO "No UTF-16/32 patterns or valid UTF-8 detected in byte array. Assumed encoding: 'ANSI (Code Page: $CodePage; $Name)'; Confidence: $(('Medium', 'Low')[$AsciiRatio -gt 0.95])."

        Return [PSCustomObject]@{
            Path         = "$Path"
            EncodingName = "ANSI (Code Page: $CodePage; $Name)"
            Encoding     = $Ansi
            Confidence   = ('Medium', 'Low')[$AsciiRatio -gt 0.95]
            Details      = 'Not valid UTF-8, no UTF-16/32 patterns detected. Single-byte code page likely.'
        }
    }
    #endregion

    #region Write-Log
    Function Write-Log {
        [CmdletBinding()]
        [OutputType([Void])]

        Param (
            [Parameter(Mandatory, Position = 0)][String]$Type,
            [Parameter(Position = 1)][String]$Message = '',
            [DateTime]$TimeStamp = [DateTime]::Now, # Earliest time to capture real timestamp (not for specifying timestamp)
            [Switch]$NoSource, [Switch]$NoTimestamp
        )

        [String]$EntryPrefix = $TimeStamp.ToString('[yyyy.MM.dd HH:mm:ss.fff] ')
        [String]$PaddedType  = $Type.ToUpper().PadRight(6) + ': '

        If ($NoTimestamp.IsPresent) {$EntryPrefix = ''}
        
        $EntryPrefix += $PaddedType

        [Management.Automation.CallStackFrame[]]$CallStack = Get-PSCallStack
        [String]$Source = $CallStack[1].FunctionName + ' : '
        $EntryPrefix   += '    ' * [Math]::Max(0, $CallStack.Count - 4)

        If ($NoSource.IsPresent) {$Source = ''}

        [String[]]$LogData = ($EntryPrefix + $Source + $Message) -Split "`n" -Join "`n$(' ' * (4 + $EntryPrefix.Length))" -Split "`n"

        Set-Utf8Content $Global:SessionLog $LogData -Append -NoLog
    }
    #endregion

    #region Measure-TransferRate
    Function Measure-TransferRate {
        [CmdletBinding()]
        [OutputType([String])]

        Param (
            [Parameter(Mandatory, Position = 0)][Double]$Duration,
            [Parameter(Mandatory, Position = 1)][UInt32]$Bytes,
            [ValidateSet('B/s', 'kB/s', 'MB/s', 'GB/s')][String]$Unit
        )

        [Double]$BytesPerSecond = $Bytes / $Duration

        If ($PSBoundParameters.ContainsKey('Unit')) {
            [String]$UnitSymbol    = $Unit.ToLower().Replace('b', 'B').Replace('m', 'M').Replace('g', 'G')
            [Double]$ConvertedRate = Switch ($UnitSymbol) {
                'B/s'  {$BytesPerSecond}
                'kB/s' {$BytesPerSecond / 1kB}
                'MB/s' {$BytesPerSecond / 1MB}
                'GB/s' {$BytesPerSecond / 1GB}
            }
        }
        Else {[Double]$ConvertedRate, [String]$UnitSymbol = ((($BytesPerSecond / 1MB), 'MB/s'), (($BytesPerSecond / 1kB), 'kB/s'))[$BytesPerSecond -lt 1MB]}

        Return "$(([Math]::Round($ConvertedRate, 2), [Math]::Round($ConvertedRate))[$UnitSymbol -eq 'B/s']) $UnitSymbol"
    }
    #endregion
    
    #region Get-ModRepoFile
    Function Get-ModRepoFile {
        [CmdletBinding(DefaultParameterSetName = 'NoIWR')]
        [OutputType([Microsoft.PowerShell.Commands.BasicHtmlWebResponseObject], [Object[]])]

        Param (
            [Parameter(Mandatory, Position = 0)][String]$File,
            [Parameter(ParameterSetName = 'NoIWR', Position = 1)][Byte]$X,
            [Parameter(ParameterSetName = 'NoIWR', Position = 2)][String]$State,
            [Parameter(ParameterSetName = 'NoIWR', Position = 3)][String]$Hash,
            [Parameter(Mandatory, ParameterSetName = 'IWR')][Switch]$UseIwr,
            [Parameter(ParameterSetName = 'IWR')][String]$SaveAs,
            [String]$Repository = $Global:RepositoryUrl,
            [UInt16]$Timeout    = 15000
        )

        Trap {
            Write-Log ERROR "$($_.Exception.Message)"

            Try {$CryptoProvider.Dispose()} Catch {}
            Try {$FileStream.Dispose()}     Catch {}
            Try {$DownloadStream.Dispose()} Catch {}
            Try {$HttpClient.Dispose()}     Catch {}

            Throw $_
        }

        Write-Log INFO "Received download request of '$File' from '$Repository' ('$Repository/$File')."

        If ($Global:OfflineMode) {
            Write-Log ERROR "$($Global:ScriptDetails['ShortTitle']) is running in Offline Mode. Unable to download file '$File'."
            Throw 'Offline mode is enabled. Unable to download files.'
        }

        [Uri]$Uri = "$Repository/$File"

        If ($PSCmdlet.ParameterSetName -eq 'IWR') {
            Write-Log INFO "Invoke-WebRequest | Initializing WebRequest for download of '$Uri'."
            [Hashtable]$IwrSplat = @{Uri = $Uri; TimeoutSec = $Timeout}

            If (![String]::IsNullOrWhiteSpace($SaveAs)) {$IwrSplat['OutFile'] = $SaveAs}

            Write-Log INFO "Invoke-WebRequest | Downloading '$Uri' $(('into memory.', "to '$SaveAs'.")[![String]::IsNullOrWhiteSpace($SaveAs)])."
            
            Try     {Return Invoke-WebRequest @IwrSplat}
            Catch   {Write-Log ERROR "Invoke-WebRequest | Failed to download file: $($_.Exception.Message)"; Throw $_}
            Finally {Write-Log INFO "Invoke-WebRequest | Successfully downloaded '$Uri'."}
        }

        Write-Log INFO "HttpClient | Initializing HTTP client for download of '$File' from '$Repository'."
        [Net.Http.HttpClient]$HttpClient = [Net.Http.HttpClient]::New()
        $HttpClient.Timeout              = [TimeSpan]::FromMilliseconds($Timeout)
        $HttpClient.DefaultRequestHeaders.Add('User-Agent', $Global:ScriptDetails['ShortTitle'])

        [Net.Http.HttpResponseMessage]$RepoResponse = $HttpClient.GetAsync($Uri, [Net.Http.HttpCompletionOption]::ResponseHeadersRead).Result

        If (!$RepoResponse.IsSuccessStatusCode) {
            Write-Log ERROR "HttpClient | Failed to download file:`n$($RepoResponse.StatusCode)"
            Throw "Failed to download file: $($RepoResponse.StatusCode)"
        }

        [UInt64]$DownloadSize = $RepoResponse.Content.Headers.ContentLength

        [UInt32]$BufferSize = [Math]::Pow(2, [Math]::Floor([Math]::Log([Math]::Min($DownloadSize, [GC]::GetTotalMemory($False) / 10), 2)))
        [Byte[]]$Buffer     = [Byte[]]::New($BufferSize)
        Write-Log INFO "HttpClient | Ready to transfer $DownloadSize bytes to '$File'."
        
        [Security.Cryptography.SHA1CryptoServiceProvider]$CryptoProvider = [Security.Cryptography.SHA1CryptoServiceProvider]::New()
        Write-Log INFO 'CryptoProvider | Ready for blockwise SHA1 computation.'

        [Diagnostics.Stopwatch]$Interval = [Diagnostics.Stopwatch]::New()
        [IO.FileStream]$FileStream       = [IO.FileStream]::New($File, [IO.FileMode]::Create)
        [IO.Stream]$DownloadStream       = $RepoResponse.Content.ReadAsStreamAsync().Result
        
        Write-Log INFO "Download started. Block size: $BufferSize"

        $Interval.Start()

        [UInt64]$BytesRead       = $DownloadStream.Read($Buffer, 0, $Buffer.Length)
        [UInt64]$BytesDownloaded = $BytesRead

        [UInt32]$Unit, [String]$Symbol, [Byte]$Decimals = Switch ($DownloadSize) {
            {$_ -lt 1000kB} {1kB, 'kB', 0; Break}
            {$_ -lt 1000MB} {1MB, 'MB', 0; Break}
            {$_ -ge 1000MB} {1GB, 'GB', 2; Break}
        }
        [String]$ConvertedDownload = "$([Math]::Round($DownloadSize / $Unit, $Decimals)) $Symbol"
        [UInt64]$IntervalBytes, [Double]$ConvertedBytes, [String]$TransferRate = 0, 0, '0 kB/s'

        While ($BytesRead -gt 0) {

            $FileStream.Write($Buffer, 0, $BytesRead)

            [Void]$CryptoProvider.TransformBlock($Buffer, 0, $BytesRead, $Null, $Null)
            
            $BytesRead        = $DownloadStream.Read($Buffer, 0, $Buffer.Length)
            $BytesDownloaded += $BytesRead
            $ConvertedBytes   = [Math]::Round($BytesDownloaded / $Unit, $Decimals)

            If ($Interval.ElapsedMilliseconds -ge $Global:DrawFrequency) {
                $TransferRate  = Measure-TransferRate $Interval.Elapsed.TotalSeconds ($BytesDownloaded - $IntervalBytes)
                $IntervalBytes = $BytesDownloaded
                $Interval.Restart()
            }

            [Console]::SetCursorPosition($X, [Console]::CursorTop)
            Write-Host -NoNewline -ForegroundColor Green ("$State " + "$ConvertedBytes".PadLeft(5) + "/$ConvertedDownload ($TransferRate)").PadRight(48)
            Write-Host -NoNewline $DoubleV_Trail
        }

        $Interval.Stop()

        If ($BytesDownloaded -eq 0) {
            Write-Log ERROR "HttpClient | Download failed: No data received.`nBD=$BytesDownloaded,BR=$BytesRead,DS=$DownloadSize,BS=$BufferSize"
            Throw "Download failed: BD=$BytesDownloaded,BR=$BytesRead,DS=$DownloadSize,BS=$BufferSize"
        }

        [Void]$CryptoProvider.TransformFinalBlock($Buffer, 0, 0)
        [String]$FileHash = [BitConverter]::ToString($CryptoProvider.Hash) -Replace '-', ''
        Write-Log INFO "CryptoProvider | Block transformation complete. SHA1 Hash: $FileHash"

        If ('Hash' -In $PSBoundParameters.Keys -And $FileHash -ne $Hash) {
            Write-Log ERROR "HttpClient | Download failed: FileHash mismatch for '$File'`nExpected: $Hash`nActual:   $FileHash"
            Throw 'Download failed: Hash mismatch'
        }

        Write-Log INFO "HttpClient | Download completed. $BytesDownloaded bytes ($ConvertedDownload) transferred."

        $DownloadStream.Dispose()
        $CryptoProvider.Dispose()
        $FileStream.Dispose()
        $HttpClient.Dispose()
        
        Return $ConvertedDownload, $BytesDownloaded, $FileHash
    }
    #endregion

    #region Test-PSHostCompatibility
    Function Test-PSHostCompatibility {
        [CmdletBinding()]
        [OutputType([Bool])]
        
        [Bool]$IsCompatible = $Host.UI.SupportsVirtualTerminal
        If (!$IsCompatible) {Write-Log ERROR "PSHost compatibility check: FAIL -- $($Host.Name) | Incompatible."}
        Else                {Write-Log INFO "PSHost compatibility check: PASS -- $($Host.Name) | Compatible."}

        Return $IsCompatible
    }
    #endregion

    #region Test-ModActive
    Function Test-ModActive {
        [CmdletBinding()]
        [OutputType([Bool])]

        Param ([Parameter(Mandatory)][String]$Mod)

        Write-Log INFO 'Received mod usage status request.'

        If (!$Global:GameLogPath.Exists -Or !(Test-GameRunning)) {Return $False}

        [Regex]$MountedPattern   = ' \: \[mod_package_manager\] Mod ".+" has been mounted\. \(package_name\: ' + $Mod + ','
        [Regex]$UnmountedPattern = ' \: \[(zip|hash)fs\] ' + $Mod + '\.(scs|zip)\: Unmounted\.?'
        
        ForEach ($Line in Get-FileContent $Global:GameLogPath) {
            If ($Line -Match $MountedPattern)   {[Bool]$IsLoaded = $True}
            If ($Line -Match $UnmountedPattern) {[Bool]$IsLoaded = $False}
        }
        Write-Log INFO "Mod '$Mod' is $(('not ', '')[$IsLoaded])loaded."

        Return $IsLoaded
    }
    #endregion

    #region Test-FreeDiskSpace
    Function Test-FreeDiskSpace {
        [CmdletBinding()]
        [OutputType([Bool])]

        Param (
            [Parameter(Mandatory, Position = 0)]
            [UInt64]$Size,

            [Parameter(Position = 1)]
            [Alias('Add')]
            [UInt64]$Margin = 0,

            [Parameter(Position = 2)]
            [ValidateRange(1, [Byte]::MaxValue)]
            [Alias('Mul')]
            [Byte]$Multiplier = 1,

            [String]$Path = $Global:GameRootDirectory
        )

        Write-Log INFO "Received free disk space check request of $Size bytes for $Path'."

        If ($IsWindows) {[IO.DriveInfo]$Drive = [IO.Path]::GetPathRoot($Path)}
        Else {
            # Pick the mount point that contains the path (the filesystem root would misreport other mounts)
            [String]$FullPath = [IO.Path]::GetFullPath($Path)
            [IO.DriveInfo]$Drive = [IO.DriveInfo]::GetDrives() |
                Where-Object {$FullPath -eq $_.Name -Or $FullPath.StartsWith($_.Name.TrimEnd('/') + '/')} |
                Sort-Object {$_.Name.Length} -Descending |
                Select-Object -First 1
        }

        Write-Log INFO "Resolved drive for path '$Path': '$($Drive.Name)' - Free disk space: $($Drive.AvailableFreeSpace)/$($Drive.TotalSize) bytes."

        [UInt64]$TotalModifier = (($Size * $Multiplier), 0)[$Multiplier -eq 1] + $Margin
        [UInt64]$TotalSize     = $Size + $TotalModifier

        [Bool]$Result = $Drive.AvailableFreeSpace -ge $TotalSize

        If ($Result) {Write-Log INFO "Disk space check PASSED : Disk space sufficient. Required $Size $(('', "(+$TotalModifier)")[$TotalModifier -ne 0]) bytes."}
        Else         {Write-Log ERROR "Disk space check FAILED : Insufficient disk space. Required $Size $(('', "(+$TotalModifier)")[$TotalModifier -ne 0]) bytes."}
    
        Return $Result
    }
    #endregion

    #region New-Shortcut
    Function New-Shortcut {
        [CmdletBinding()]
        [OutputType([Void])]

        Param (
            [Parameter(Mandatory, Position = 0)][String]$TargetPath,
            [Parameter(Position = 1)][String]$ShortcutPath,
            [Parameter(Position = 2)][String]$Arguments,
            [Parameter(Position = 3)][String]$WorkingDirectory,
            [Parameter(Position = 4)][String]$Description,
            [Parameter(Position = 5)][String]$IconLocation
        )

        If (!$IsWindows) {
            # Linux has no .lnk files - create a freedesktop.org .desktop launcher instead
            [String[]]$Entry = @('[Desktop Entry]', 'Type=Application', 'Name=' + [IO.Path]::GetFileNameWithoutExtension($ShortcutPath), "Exec=`"$TargetPath`" $Arguments")
            If ($WorkingDirectory) {$Entry += "Path=$WorkingDirectory"}
            If ($Description)      {$Entry += "Comment=$Description"}
            If ($IconLocation)     {$Entry += "Icon=$IconLocation"}

            [IO.File]::WriteAllText($ShortcutPath, ($Entry -Join "`n") + "`n")
            [IO.File]::SetUnixFileMode($ShortcutPath, [IO.UnixFileMode]'UserRead, UserWrite, UserExecute, GroupRead, OtherRead')
            Return
        }

        [__ComObject]$Shortcut = $Global:wScriptShell.CreateShortcut($ShortcutPath)
        $Shortcut.TargetPath   = $TargetPath

        If ($Arguments)        {$Shortcut.Arguments        = $Arguments}
        If ($WorkingDirectory) {$Shortcut.WorkingDirectory = $WorkingDirectory}
        If ($Description)      {$Shortcut.Description      = $Description}
        If ($IconLocation)     {$Shortcut.IconLocation     = $IconLocation}

        $Shortcut.Save()
    }
    #endregion

    #region Get-StringHash
    Function Get-StringHash {
        [CmdletBinding(DefaultParameterSetName = 'String')]
        [OutputType([String])]

        Param (
            [Parameter(Mandatory, ParameterSetName = 'String', Position = 0)]
            [String[]]$String,

            [Parameter(Mandatory, ParameterSetName = 'Bytes', Position = 0)]
            [Byte[]]$Bytes,

            [Parameter(Position = 1)]
            [ValidateSet('CRC32', 'SHA1', 'SHA256', 'SHA384', 'SHA512', 'MD5')]
            [String]$Algorithm = 'SHA256',

            [Parameter(ParameterSetName = 'String')]
            [Text.Encoding]$Encoding = [Text.UTF8Encoding]::New($False)
        )

        If ($PSBoundParameters.ContainsKey('String')) {[Byte[]]$Bytes = $Encoding.GetBytes($String -Join "`n")}

        If ($Algorithm -eq 'CRC32') {
            Return ([Crc32Helper]::Compute($Bytes, $Bytes.Count).ToString('X8'))
        }
        Else {
            [Hashtable]$GfhSplat = @{InputStream = [IO.MemoryStream]::New($Bytes); Algorithm = $Algorithm}
            Return (Get-FileHash @GfhSplat).Hash
        }
    }
    #endregion

    #region Test-FileHash
    Function Test-FileHash {
        [CmdletBinding()]
        [OutputType([Bool])]

        Param (
            [Parameter(Position = 0)][IO.FileInfo]$File,
            [Parameter(Mandatory, Position = 1)][String]$Hash,
            [Parameter(Position = 2)][UInt64]$Size
        )

        Write-Log INFO "Received FileHash test request for '$File' expecting hash: $Hash$(('', " and file size: $Size")[$PSBoundParameters.ContainsKey('Size')])."

        [String]$FName = $File.Name
        
        If (!$File.Exists) {Write-Log INFO "FAILED - Cannot find file '$FName'."; Return $False}
        Else               {Write-Log INFO "File '$FName' exists. Size: $($File.Length) bytes. Continuing."}

        If ($Size) {
            If ($File.Length -ne $Size) {Write-Log INFO "FAILED - File size mismatch for file '$FName'. Expected $Size, got $($File.Length)."; Return $False}
            Else                        {Write-Log INFO "File size matches expected size for file '$FName'. Continuing."}
        }
        Else {Write-Log INFO "No expected file size provided for file '$FName'. Skipped size check."}

        Try {
            [UInt64]$Buffer        = [Math]::Pow(2, [Math]::Floor([Math]::Log([Math]::Min($File.Length, [GC]::GetTotalMemory($False) / 4), 2)))
            [IO.FileStream]$Stream = [IO.FileStream]::New($File, [IO.FileMode]::Open, [IO.FileAccess]::Read, [IO.FileShare]::Read, $Buffer)
            Write-Log INFO "Initialized FileStream for file '$FName', buffer size $Buffer bytes."

            [String]$ComputedHash = [BitConverter]::ToString($Global:CryptoProvider.ComputeHash($Stream)) -Replace '-', ''
            Write-Log INFO "Hash for file '$FName' computed successfully."

            If ($ComputedHash -ne $Hash) {Write-Log INFO "FAILED - Hash mismatch for file '$FName'. Expected '$Hash', got '$ComputedHash'."; Return $False}
            Else                         {Write-Log INFO "PASSED - Computed hash matches expected hash for file '$FName'.";                  Return $True}
        }
        Catch   {Write-Log ERROR "FAILED - Failed to compute hash for file '$FName'. $($_.Exception.Message)"; Return $False}
        Finally {$Stream.Dispose()}
    }
    #endregion

    #region Test-IsBase64
    Function Test-IsBase64 {
        [CmdletBinding()]
        [OutputType([Bool])]

        Param (
            [Parameter(Mandatory, ValueFromPipeline)][String]$InputString,
            [Alias('Strip', 'Trim')][Switch]$StripWhiteSpace
        )

        BEGIN {
            Write-Log INFO "Received Base64 test request for string of length $($InputString.Length)."

            # CultureInvariant (512) -BOR ExplicitCapture (8) -BOR Compiled (4) = 524
            [Regex]$Base64Structure = [Regex]::New('(?i)^[A-Z0-9+/]{4*}([A-Z0-9+/]{4}|[A-Z0-9+/]{3}=|[A-Z0-9+/]{2}==)$', 524)
            [Regex]$Base64Basic     = [Regex]::New('(?i)^[A-Z0-9+/]+={0,2}$', 524)
        }

        PROCESS {
            If ($StripWhiteSpace.IsPresent) {
                Write-Log INFO 'Trimming whitespace from input string.'
                [Int]$_Length = $InputString.Length
                $InputString  = [Regex]::Replace($InputString, '\s', '')
                Write-Log INFO "Trimmed input string whitespace ($_Length > $($InputString.Length))."
            }

            If ($InputString.Length % 4 -ne 0)           {Write-Log INFO 'FAILED - Input string length is not a multiple of 4.'; Return $False}
            Else                                         {Write-Log INFO 'Input string length is a multiple of 4.'}

            If (!$Base64Structure.IsMatch($InputString)) {Write-Log INFO 'FAILED - Input string does not match Base64 structure pattern.'; Return $False}
            Else                                         {Write-Log INFO 'Input string matches Base64 structure pattern.'}

            If (!$Base64Basic.IsMatch($InputString))     {Write-Log INFO 'FAILED - Input string does not match Base64 formatting pattern.'; Return $True}
            Else                                         {Write-Log INFO 'Input string matches Base64 formatting pattern.'}

            Write-Log INFO 'Attempting to decode input string as Base64.'

            Try   {[Void][Convert]::FromBase64String($InputString)}
            Catch {Write-Log INFO "FAILED - Input string failed to decode: $($_.Exception.Message)"; Return $False}

            Write-Log INFO 'Input string successfully decoded as Base64.'
            Write-Log INFO 'PASSED - Input string is valid Base64 string.'

            Return $True
        }

        END {}
    }
    #endregion

    #region Test-ArrayNullOrEmpty
    Function Test-ArrayNullOrEmpty {
        [CmdletBinding()]
        [OutputType([Bool])]

        Param ([AllowEmptyCollection()][Object[]]$Array)

        If ($Null -eq $Array) {Return $True}

        Return ([Math]::Max($Array.IndexOf(''), $Array.IndexOf($Null)) -ne -1)
    }
    #endregion

    #region Get-GameConfig
    Function Get-GameConfig {
        [CmdletBinding(DefaultParameterSetName = 'Path')]
        [OutputType([Hashtable])]

        Param (
            [Parameter(ParameterSetName = 'Path')][IO.FileInfo]$ConfigPath = $Global:GameConfigPath,
            [Parameter(Mandatory, ParameterSetName = 'String')][String]$RawString
        )

        [Hashtable]$ConfigData                         = @{}
        [Collections.Generic.List[String]]$ConfigLines = [Collections.Generic.List[String]]::New()

        Switch ($PSCmdlet.ParameterSetName) {
            'Path'   {$ConfigLines.AddRange([String[]](Get-FileContent $ConfigPath)); Break}
            'String' {$ConfigLines.AddRange($RawString -Split "`n"); Break}
            Default  {Throw "Invalid parameter set '$_'."}
        }

        ForEach ($Line in $ConfigLines) {
            If ($Line -NotMatch '^uset ') {Continue}
            $Line = $Line -Replace '(?<=^)uset (?=.*$)', ''
            [String]$Name, [String]$Value = $Line -Split ' ', 2

            $Value = $Value.Trim('"')

            If     ($Value -Match '^-?\d+$')                        {[Int64]$Value  = [Int64]$Value}
            ElseIf ($Value -Match '^-?\d+\.\d+f?$')                 {[Double]$Value = [Double]($Value -Replace 'f$', '')}
            ElseIf ($Value -Like '' -Or $Value -Match '[^\d\-\.f]') {[String]$Value = [String]$Value}
            
            $ConfigData[$Name] = $Value
        }

        Return $ConfigData
    }
    #endregion

    #region New-GameConfigValues
    Function New-GameConfigValues {
        [CmdletBinding()]
        [OutputType([Hashtable])]

        Param (
            [Parameter(Mandatory)][Hashtable]$ConfigData,
            [IO.FileInfo]$ConfigPath = $Global:GameConfigPath,
            [ValidateSet('Required', 'Recommended', 'Extra')]
            [String]$Level = 'Required'
        )

        [Hashtable]$NewSettings = @{}

        If ([Int]$ConfigData['r_buffer_page_size'] -lt 60) {Write-Log WARN "'r_buffer_page_size' is too low in '$($ConfigPath.Name)'. Stability issues may occur."; $NewSettings['r_buffer_page_size'] = '60'}
        Else                                               {Write-Log INFO "'r_buffer_page_size' is configured in '$($ConfigPath.Name)'."}

        If ($Level -eq 'Required') {Return $NewSettings}

        If ($ConfigData['g_developer'] -ne '1')          {Write-Log WARN "'g_developer' is disabled in '$($ConfigPath.Name)'. Enabling will enable developer mode."; $NewSettings['g_developer'] = '1'}
        Else                                             {Write-Log INFO "'g_developer' is enabled in '$($ConfigPath.Name)'."}

        If ($ConfigData['g_console'] -ne '1')            {Write-Log WARN "'g_console' is disabled in '$($ConfigPath.Name)'. Enabling will make game console available."; $NewSettings['g_console'] = '1'}
        Else                                             {Write-Log INFO "'g_console' is enabled in '$($ConfigPath.Name)'."}

        If ($ConfigData['g_convoy_allow_load'] -ne '1')  {Write-Log WARN "'g_convoy_allow_load' is disabled in '$($ConfigPath.Name)'. Enabling will allow Save loading in convoy sessions."; $NewSettings['g_convoy_allow_load'] = '1'}
        Else                                             {Write-Log INFO "'g_convoy_allow_load' is enabled in '$($ConfigPath.Name)'."}

        If ($ConfigData['g_rain_reflect_cache'] -ne '1') {Write-Log INFO "'g_rain_reflect_cache' is disabled in '$($ConfigPath.Name)'. Enabling will improve rain reflection performance."; $NewSettings['g_rain_reflect_cache'] = '1'}
        Else                                             {Write-Log INFO "'g_rain_reflect_cache' is enabled in '$($ConfigPath.Name)'."}

        If ($ConfigData['g_gfx_all_scales'] -ne '1')     {Write-Log INFO "'g_gfx_all_scales' is disabled in '$($ConfigPath.Name)'. Enabling will allow more granular control of some graphics settings."; $NewSettings['g_gfx_all_scales'] = '1'}
        Else                                             {Write-Log INFO "'g_gfx_all_scales' is enabled in '$($ConfigPath.Name)'."}

        If ($Level -eq 'Recommended') {Return $NewSettings}

        If ([Int]$ConfigData['r_mirror_view_distance'] -lt 1000)    {Write-Log INFO "'r_mirror_view_distance' is less than target value in '$($ConfigPath.Name)'. Increasing will improve mirror rendering quality."; $NewSettings['r_mirror_view_distance'] = '1000'}
        Else                                                        {Write-Log INFO "'r_mirror_view_distance' is configured in '$($ConfigPath.Name)'."}

        If ([Int]$ConfigData['r_sun_shadow_texture_size'] -lt 4096) {Write-Log INFO "'r_sun_shadow_texture_size' is less than target value in '$($ConfigPath.Name)'. Increasing will improve shadow quality."; $NewSettings['r_sun_shadow_texture_size'] = '4096'}
        Else                                                        {Write-Log INFO "'r_sun_shadow_texture_size' is configured in '$($ConfigPath.Name)'."}

        If ([Double]$ConfigData['g_reflection_scale'] -lt 2)        {Write-Log INFO "'g_reflection_scale' is less than target value in '$($ConfigPath.Name)'. Increasing will improve reflection quality."; $NewSettings['g_reflection_scale'] = '2'}
        Else                                                        {Write-Log INFO "'g_reflection_scale' is configured in '$($ConfigPath.Name)'."}

        If ($ConfigData['g_water_reflect_actor'] -ne '1')           {Write-Log INFO "'g_water_reflect_actor' is disabled in '$($ConfigPath.Name)'. Enabling will increase water reflection detail."; $NewSettings['g_water_reflect_actor'] = '1'}
        Else                                                        {Write-Log INFO "'g_water_reflect_actor' is enabled in '$($ConfigPath.Name)'."}

        If ($ConfigData['g_rain_reflect_hookups'] -ne '1')          {Write-Log INFO "'g_rain_reflect_hookups' is disabled in '$($ConfigPath.Name)'. Enabling will increase rain reflection detail."; $NewSettings['g_rain_reflect_hookups'] = '1'}
        Else                                                        {Write-Log INFO "'g_rain_reflect_hookups' is enabled in '$($ConfigPath.Name)'."}

        If ($ConfigData['g_rain_reflect_actor'] -ne '1')            {Write-Log INFO "'g_rain_reflect_actor' is disabled in '$($ConfigPath.Name)'. Enabling will increase rain reflection detail."; $NewSettings['g_rain_reflect_actor'] = '1'}
        Else                                                        {Write-Log INFO "'g_rain_reflect_actor' is enabled in '$($ConfigPath.Name)'."}
        
        If ($ConfigData['g_rain_reflect_traffic'] -ne '1')          {Write-Log INFO "'g_rain_reflect_traffic' is disabled in '$($ConfigPath.Name)'. Enabling will increase rain reflection detail."; $NewSettings['g_rain_reflect_traffic'] = '1'}
        Else                                                        {Write-Log INFO "'g_rain_reflect_traffic' is enabled in '$($ConfigPath.Name)'."}
        
        If ($Level -eq 'Extra') {Return $NewSettings}

        Return $NewSettings
    }
    #endregion

    #region Set-GameConfig
    Function Set-GameConfig {
        [CmdletBinding()]
        [OutputType([Void])]

        Param (
            [Parameter(Mandatory, Position = 0)][Hashtable]$Settings,
            [IO.FileInfo]$ConfigPath = $Global:GameConfigPath
        )

        [String]$RawConfig = Get-FileContent $ConfigPath -Raw

        ForEach ($Item in $Settings.GetEnumerator()) {
            [Regex]$Pattern = '(?m)(?<=^uset\s+' + [Regex]::Escape($Item.Key) + '\s+").*?(?="$)'
            If ($RawConfig -Match $Pattern) {
                Write-Log INFO "Updating setting '$($Item.Key)' in '$($ConfigPath.Name)' to '$($Item.Value)'."
                $RawConfig = $Pattern.Replace($RawConfig, $Item.Value)
            }
        }

        Return $RawConfig
    }
    #endregion
    
    #region Wait-WriteAndExit
    Function Wait-WriteAndExit {
        [CmdletBinding()]
        [OutputType([String])]

        Param ([String]$InputObject, [Switch]$Restart)

        Write-Log INFO 'Received wait and exit request.'

        Write-Host -ForegroundColor Red $InputObject
        
        Unprotect-Variables
        [Void](Read-KeyPress)

        If ($Restart.IsPresent) {
            Write-Log INFO 'Executing restart routine...'
            $Global:ScriptRestart = $True
            [Void]$Global:ScriptRestart
            Return 'Restart'
        }
        If ($Null -ne $Global:SessionLog) {
            Write-Log INFO 'Opening log file and exiting.'
            Open-External $Global:SessionLog.FullName
            If (!$IsWindows) {Write-Host "Log file: $($Global:SessionLog.FullName)"}
        }
        Else {Write-Log INFO 'Exiting.'}

        Exit
    }
    #endregion

    #region Read-KeyPress
    Function Read-KeyPress {
        [CmdletBinding(DefaultParameterSetName = 'Default')]
        [OutputType([Byte])]

        Param (
            [Parameter(Position = 0)][String]$Prompt,
            [Parameter()][Alias('Fg')][ConsoleColor]$ForegroundColor = [Console]::ForegroundColor,
            [Parameter()][Alias('Bg')][ConsoleColor]$BackgroundColor = [Console]::BackgroundColor,

            [Parameter(ParameterSetName = 'Timeout', Mandatory)][UInt16]$Timeout,
            [Parameter(ParameterSetName = 'Timeout')][Char]$DefaultKey,
            [Parameter(ParameterSetName = 'Timeout')][Double]$RefreshRate = 100,
            [Parameter(ParameterSetName = 'Timeout')][ValidatePattern('^[^\r\n]+$')][String]$TimerAt,
            
            [Parameter()][Switch]$NoNewline,
            [Parameter()][Switch]$Clear
        )

        Write-Log INFO 'Received key press input request.'

        [Bool]$HasPrompt = $PSBoundParameters.ContainsKey('Prompt')
        [Bool]$HasTimer  = $PSBoundParameters.ContainsKey('TimerAt')
        
        If ($HasPrompt) {
            [Regex]$RxTimerAt = [Regex]::New([Regex]::Escape($TimerAt), 8) # 8 > [Text.RegularExpressions.RegexOptions]::Compiled

            $Prompt = [Regex]::Replace($Prompt, $Global:RxLineEndings, "`n")

            [Bool]$PromptIsMultiLine = ($Prompt -Split "`n").Count -gt 1
            If ($HasTimer) {
                [String]$InitPrompt = $Prompt
                $Prompt             = [Regex]::Replace($InitPrompt, $RxTimerAt, $Timeout)
                If ($PromptIsMultiLine) {[UInt16[]]$Len = $Prompt -Split "`n" | ForEach-Object {$_.Length}}
                Else                    {[UInt16]$Len   = $Prompt.Length}
            }
            [Hashtable]$_Splat = @{
                ForegroundColor = $ForegroundColor
                BackgroundColor = $BackgroundColor
                NoNewline       = $NoNewline.IsPresent
            }
            [Hashtable]$ClearSplat  = $_Splat
            [Hashtable]$PromptSplat = $_Splat

            Remove-UnknownColors $_Splat
            $ClearSplat['Object']  = $Prompt -Replace '[^\n]', ' '
            $PromptSplat['Object'] = $Prompt

            [Hashtable]$InitPos = @{X = [Console]::CursorLeft; Y = [Console]::CursorTop}

            Write-Host @PromptSplat
        }

        Clear-InputBuffer
        Write-Log INFO 'Flushed input buffer.'

        If ($PSCmdlet.ParameterSetName -eq 'Timeout') {
            Write-Log INFO "Awaiting key press. $Timeout second timeout..."

            [Double]$Duration = 0
            [UInt32]$SecsLeft = $Timeout + 1
            [DateTime]$Start  = [DateTime]::Now

            While ($Duration -le $Timeout) {
                If ($HasPrompt -And $HasTimer) {
                    [UInt32]$Diff = Limit-Range ([Math]::Ceiling($Timeout - $Duration)) 0 $Timeout
                    If ($Diff -ne $SecsLeft) {
                        $Prompt                = [Regex]::Replace($InitPrompt, $RxTimerAt, "$Diff")
                        $PromptSplat['Object'] = $Prompt
                        If ($PromptIsMultiLine) {
                            [UInt16[]]$nLen = $Prompt -Split "`n" | ForEach-Object {$_.Length}
                            If ("$nLen" -ne "$Len") {
                                [String[]]$Clear      = For ($i = 0; $i -lt $Len.Count; $i++) {$Len[$i] = [Math]::Max($Len[$i], $nLen[$i]); ' ' * $Len[$i]}
                                $ClearSplat['Object'] = $Clear -Join "`n"
                            }
                        }
                        Else {[UInt16]$nLen = $Prompt.Length}

                        If ("$nLen" -ne "$Len") {
                            [String[]]$Clear      = For ($i = 0; $i -lt $Len.Count; $i++) {$Len[$i] = [Math]::Max($Len[$i], $nLen[$i]); ' ' * $Len[$i]}
                            $ClearSplat['Object'] = $Clear -Join "`n"

                            [Console]::SetCursorPosition($InitPos.X, $InitPos.Y)
                            Write-Host @ClearSplat
                        }
                        [Console]::SetCursorPosition($InitPos.X, $InitPos.Y)
                        Write-Host @PromptSplat

                        $SecsLeft = $Diff
                    }
                }
                If ([Console]::KeyAvailable) {[Byte]$KeyCode = [Int][Console]::ReadKey($True).Key; Break}
                Start-Sleep -Milliseconds $RefreshRate
                $Duration = ([DateTime]::Now - $Start).TotalSeconds
            }
            [Byte]$KeyPress = If ($Null -eq $KeyCode) {Write-Log INFO "Timed out. Using default keypress: $DefaultKey"; $DefaultKey} Else {Write-Log INFO "Keypress received: $KeyCode"; $KeyCode}
        }
        Else {
            Write-Log INFO 'Awaiting key press...'
            [Byte]$KeyPress = [Int][Console]::ReadKey($True).Key
            Write-Log INFO "Keypress received: $KeyPress"
        }

        If ($Clear.IsPresent -And $HasPrompt) {
            [UInt16[]]$nLen = $PromptSplat.Object -Split "`n" | ForEach-Object {$_.Length}
            If ("$nLen" -ne "$Len") {
                [String[]]$Clear      = For ($i = 0; $i -lt $Len.Count; $i++) {$Len[$i] = [Math]::Max($Len[$i], $nLen[$i]); ' ' * $Len[$i]}
                $ClearSplat['Object'] = $Clear -Join "`n"
            }
            [Console]::SetCursorPosition($InitPos.X, $InitPos.Y)
            Write-Host @ClearSplat
            [Console]::SetCursorPosition($InitPos.X, $InitPos.Y)
        }
        
        Clear-InputBuffer
        Write-Log INFO 'Flushed input buffer.'

        Return $KeyPress
    }
    #endregion

    #region Set-ForegroundWindow
    Function Set-ForegroundWindow {
        [CmdletBinding(DefaultParameterSetName = 'PID')]
        [OutputType([Void])]

        Param (
            [Parameter(ParameterSetName = 'Self', Mandatory)]
            [Switch]$Self,

            [Parameter(ParameterSetName = 'Self')]
            [Parameter(ParameterSetName = 'PID')]
            [UInt32]$Id = $Pid,

            [Parameter(ParameterSetName = 'Name', Mandatory)]
            [Parameter(ParameterSetName = 'Name_WHnd', Mandatory)]
            [Parameter(ParameterSetName = 'Name_Title', Mandatory)]
            [Parameter(ParameterSetName = 'Name_Both', Mandatory)]
            [String]$Name,
            
            [Parameter(ParameterSetName = 'Name_WHnd', Mandatory)]
            [Parameter(ParameterSetName = 'Name_Both', Mandatory)]
            [IntPtr]$Handle,
            
            [Parameter(ParameterSetName = 'Name_Title', Mandatory)]
            [Parameter(ParameterSetName = 'Name_Both', Mandatory)]
            [String]$Title
        )

        $ParamSets    = $PSCmdlet.MyInvocation.MyCommand.ParameterSets.Name
        Write-Log DEBUG "`$ParamSets DATA TYPE: '$($ParamSets.GetType().FullName)'"
        [Management.Automation.WildcardPattern]$TitlePattern = [Management.Automation.WildcardPattern]::New($Title, 2 -bor 4) # Options - 0=None, 1=Compiled, 2=IgnoreCase, 4=CultureInvariant
        [Void]$TitlePattern # Suppresses false unused variable warning. Used in Default case of Switch ($PSCmdlet.ParameterSetName) statement.
        If (!$Handle) {[IntPtr]$Handle = [IntPtr]::Zero}

        [String]$Msg        = 'Received set foreground window request for '
        [String[]]$NameEval = @('($_.MainWindowHandle -ne $Handle)', '')

        [String]$Filter, [String]$Info = Switch ($PSCmdlet.ParameterSetName) {
            'Self'  {@('', "$_ (PID $Id)."); Break}
            'PID'   {@('', "process ID $Id."); Break}
            'Name'  {@($NameEval[0], "$($NameEval[1]) process name '$Name'."); Break}
            Default {
                $NameEval = Switch ($_) {
                    'Name_WHnd'  {@("!$($NameEval[0])", " (WHnd: $Handle)."); Break}
                    'Name_Title' {@("$($NameEval[0]) -And `$TitlePattern.IsMatch(`$_.MainWindowTitle)", " (Title: $Title)."); Break}
                    'Name_Both'  {@("!$($NameEval[0]) -And `$TitlePattern.IsMatch(`$_.MainWindowTitle)", " (WHnd: $Handle, Title: $Title).")
                    Default      {Throw 'Invalid parameter set name.'}
                }}
                $NameEval[1] = "process name '$Name'." + $NameEval[1]
                $NameEval; Break
            }
        }
        Write-Log INFO ($Msg + $Info)
        Write-Log INFO "ParameterSets: $($ParamSets -Join ', '))"

        [ScriptBlock]$FilterScript = [ScriptBlock]::Create($Filter)
        Write-Log INFO "Set FilterScript: $Filter"

        Try {
            [Diagnostics.Process]$Target = Switch ($PSCmdlet.ParameterSetName) {
                {$_ -Match '^(PID)|(Self)$'} {[Diagnostics.Process]::GetProcessById($Id)[0]; Break}
                {$_ -Match '^Name'}          {([Diagnostics.Process]::GetProcessesByName($Name) | Where-Object $FilterScript)[0]; Break}
            }
        }
        Catch {
            Write-Log ERROR "Failed to fetch target process: $($_.Exception.Message)"
            Write-Log ERROR 'Request cancelled.'
        }

        [UInt32]$TargetPid  = $Target.Id
        [IntPtr]$TargetWhnd = $Target.MainWindowHandle
        [String]$TargetName = $Target.Name
        Write-Log INFO "Fetched target process information: Name '$TargetName', PID: $TargetPid, WHnd: $TargetWhnd."

        If (!$IsWindows) {
            # Window handles are not exposed by .NET on Linux - activate the terminal window through an X11 tool if one is available
            [String]$WindowId = $Global:TerminalWindowId
            If     (!$WindowId)                                       {Write-Log INFO 'No terminal window ID is known. Skipping window activation.'}
            ElseIf (Get-Command xdotool -CommandType Application -ErrorAction SilentlyContinue) {& xdotool windowactivate $WindowId 2>$Null; Write-Log INFO "Requested activation of window '$WindowId' using xdotool."}
            ElseIf (Get-Command wmctrl -CommandType Application -ErrorAction SilentlyContinue)  {& wmctrl -i -a $WindowId 2>$Null; Write-Log INFO "Requested activation of window '$WindowId' using wmctrl."}
            Else                                                      {Write-Log INFO 'Neither xdotool nor wmctrl is available. Skipping window activation.'}
            Return
        }

        [Void]$Global:wScriptShell.AppActivate($TargetPid)
        [Void][WindowsAPI]::SetForegroundWindow($TargetWhnd)

        If ([WindowsAPI]::GetForegroundWindow() -eq $TargetWhnd) {Write-Log INFO "Activated PID $TargetPid and set foreground window to handle '$TargetWhnd'."}
        Else                                                     {Write-Log ERROR "Failed to set foreground window to handle '$TargetWhnd'."}
    }
    #endregion

    #region ConvertFrom-ActiveModEntry
    Function ConvertFrom-ActiveModEntry {
        [CmdletBinding()]
        [OutputType([Hashtable])]

        Param (
            [Parameter(Position = 0)][String]$Locator,
            [Parameter(Position = 1)][String]$Name
        )

        Write-Log INFO "Received mod source conversion request for '$Locator'."

        [String]$Type, [String]$Hex = $Locator -Split '\.', 2
        $Type = ('Local', 'Workshop')[$Type -eq 'mod_workshop_package']

        [String]$Converted = Switch ($Type) {
            'Local'    {"$Global:GameModDirectory/$Locator.scs"; Break}
            'Workshop' {"$Global:WorkshopDirectory/" + [String][UInt32]"0x$Hex"; Break}
            Default    {Throw "Invalid mod source type '$_'."}
        }
        Write-Log INFO "Converted '$Locator' >> '$Converted'"
        
        Return [Hashtable]@{
            Name       = $Name
            Type       = $Type
            Source     = $Locator
            SourcePath = $Converted
            SourceName = [IO.Path]::GetFileName($Converted)
        }
    }
    #endregion

    #region Convert-ProfileFolderName
    Function Convert-ProfileFolderName {
        [CmdletBinding()]
        [OutputType([String])]

        Param ([String]$Directory = $Global:ActiveProfile)

        Write-Log INFO 'Received profile folder conversion request.'

        If ($Directory.StartsWith('CLOUD:')) {
            Write-Log INFO "Discarding CLOUD: prefix from profile folder name '$Directory'."
            $Directory = $Directory.Substring(6)
        }

        [Char[]]$Converted = For ([UInt16]$Index = 0; $Index -lt $Directory.Length; $Index += 2) {[Char][Byte]"0x$($Directory.Substring($Index, 2))"}
        Write-Log INFO "Converted profile folder name '$Directory' to '$($Converted -Join '')'."
        
        Return $Converted -Join ''
    }
    #endregion

    #region ConvertTo-PlainTextProfileUnit
    Function ConvertTo-PlainTextProfileUnit {
        [CmdletBinding()]
        [OutputType([Void])]

        Param (
            [IO.FileInfo]$File    = $Global:ProfileUnit,
            [IO.FileInfo]$OutFile = $Global:TempProfileUnit,
            [Switch]$OnFile
        )

        Write-Log INFO "Received profile decryption request for '$File'."

        [Byte[]]$Raw = [SIIDecryptSharp.Decryptor]::Decrypt($File, $True)

        Write-Log INFO "Profile unit decrypted successfully. Writing bytes ($($Raw.Count)) to '$OutFile'."

        [IO.File]::WriteAllBytes($OutFile, $Raw)

        Write-Log INFO "Successfully decrypted profile unit '$File' to plaintext unit '$OutFile'."

        If ((Get-ProfileUnitFormat $OutFile) -eq 'Binary') {Throw 'Profile unit decoder failed to convert to plaintext profile text format.'}
    }
    #endregion

    #region Test-WorkshopModInstalled
    Function Test-WorkshopModInstalled {
        [CmdletBinding()]
        [OutputType([Bool])]

        Param ([Parameter(Mandatory)][IO.DirectoryInfo]$ModFolder)

        Write-Log INFO 'Received Workshop mod install status request.'

        [Bool]$Result = $False

        If ($ModFolder.Exists) {
            If ($ModFolder.EnumerateFileSystemInfos().Count -eq 0) {Write-Log INFO "Workshop mod folder '$ModFolder' exists but is empty."}
            Else                                                   {$Result = $True}
        }

        Write-Log INFO "Test for Workshop mod '$ModFolder' returned $Result."

        Return $Result
    }
    #endregion

    #region Import-Vdf
    Function Import-Vdf {
        [CmdletBinding()]
        [OutputType([PSCustomObject])]

        Param (
            [Parameter(Mandatory, Position = 0)]
            [ValidateScript({ $_.Exists })]
            [IO.FileInfo]$Path
        )

        Write-Log INFO "Received VDF import request: $Path"

        [String]$RawVdf = Get-FileContent -Path $Path -Raw

        # Tokenize: quoted strings OR braces
        # This ignores whitespace and newlines entirely.
        [Text.RegularExpressions.MatchCollection]$TokenMatches = [Regex]::Matches($RawVdf, '"([^"\\]*(?:\\.[^"\\]*)*)"|\{|\}')

        [PSCustomObject]$Root = [PSCustomObject]@{}

        [System.Collections.Generic.Stack[PSCustomObject]]$ObjectStack = [System.Collections.Generic.Stack[PSCustomObject]]::New()
        [System.Collections.Generic.Stack[String]]$KeyStack            = [System.Collections.Generic.Stack[String]]::New()

        [PSCustomObject]$Current = $Root
        [String]$PendingString   = $Null

        Write-Log DEBUG "Beginning VDF parse with $($TokenMatches.Count) tokens."

        ForEach ($Match in $TokenMatches) {

            [String]$Token = $Match.Value

            If ($Token -eq '{') {
                # Start a new object scope.
                $ObjectStack.Push($Current)

                [PSCustomObject]$NewObj = [PSCustomObject]@{}

                If (![String]::IsNullOrEmpty($PendingString)) {
                    # Named object: Remember key to attach on close
                    $KeyStack.Push($PendingString)
                    $PendingString = $Null
                }
                Else {
                    # Anonymous scope (no key). Mark with a null sentinel.
                    $KeyStack.Push($Null)
                }

                $Current = $NewObj
                Continue
            }

            If ($Token -eq '}') {
                If ($ObjectStack.Count -lt 1 -Or $KeyStack.Count -lt 1) {
                    Write-Log ERROR "VDF Parse Error: Encountered '}' with an empty stack (Objects=$($ObjectStack.Count), Keys=$($KeyStack.Count))."
                    Throw "VDF Parse Error: Encountered '}' with an empty stack (Objects=$($ObjectStack.Count), Keys=$($KeyStack.Count))."
                }

                [PSCustomObject]$Parent = $ObjectStack.Pop()
                [String]$Key            = $KeyStack.Pop()

                If (![String]::IsNullOrEmpty($Key) -And $Key.Length -gt 0) {
                    # Attach closed object to parent
                    $Parent | Add-Member -MemberType NoteProperty -Name $Key -Value $Current -Force
                }
                Else {
                    # Anonymous block - Nothing to attach by name.
                    Write-Log DEBUG "Encountered anonymous block with no key."
                    # Store in a list property instead of if they're needed at all.
                }

                $Current       = $Parent
                $PendingString = $Null
                Continue
            }

            # It's a quoted string; extract content (group 1) and unescape \" and \\ minimally
            [String]$String = $Match.Groups[1].Value -Replace '\\\\', '\' -Replace '\\"', '"'

            If ([String]::IsNullOrEmpty($PendingString)) {$PendingString = $String}
            Else {
                # We have key/value
                $Current | Add-Member -MemberType NoteProperty -Name $PendingString -Value $String -Force
                $PendingString = $Null
            }
        }

        If ($ObjectStack.Count -ne 0 -Or $KeyStack.Count -ne 0) {
            Write-Log ERROR "VDF Parse Error: Unbalanced braces (Objects=$($ObjectStack.Count), Keys=$($KeyStack.Count))."
            Throw "VDF Parse Error: Unbalanced braces (Objects=$($ObjectStack.Count), Keys=$($KeyStack.Count))."
        }

        Write-Log INFO 'VDF import completed successfully.'

        Return $Root
    }
    #endregion

    #region Convert-SteamId
    Function Convert-SteamId {
        [CmdletBinding(DefaultParameterSetName = 'Auto')]
        [OutputType([UInt32], [UInt64], [String], [PSCustomObject])]

        Param (
            # Accepts:
            # - SteamID64: 7656119...
            # - AccountID/SteamID32: 0..4294967295
            # - SteamID2: STEAM_0:1:12345
            # - SteamID3: [U:1:12345]
            [Parameter(Mandatory, Position = 0)]
            [Alias('SteamId', 'Input', 'Id')]
            [Object]$SteamIdInput,

            [Parameter(Mandatory, Position = 1)]
            [ValidateSet('SteamID64', 'AccountID', 'SteamID32', 'SteamID3', 'SteamID2', 'ID64', 'ID', 'ID32', 'ID3', 'ID2', 'All', '*')]
            [Alias('To')]
            [String]$Type,

            # Optional hint. Auto-detect if omitted.
            [Parameter(Position = 2, ParameterSetName = 'Explicit')]
            [ValidateSet('Auto', 'SteamID64', 'AccountID', 'SteamID32', 'SteamID3', 'SteamID2', 'ID64', 'ID', 'ID32', 'ID3', 'ID2')]
            [String]$From = 'Auto'
        )

        Write-Log INFO "Received SteamID conversion request for '$SteamIdInput' to $(("ID type '$Type'", "all ID types")[ $Type -Match '\*|All' ]). Type hint: '$From'."

        [UInt64]$SteamId64Base = 76561197960265728                   # SteamID64 base value (not an actual SteamID64)
        [String]$IdString      = ($SteamIdInput -As [String]).Trim() # Input as string

        [String]$NormType = Switch ($Type) {
            'ID64'  {'SteamID64';  Break}
            'ID32'  {'AccountID';  Break}
            'ID'    {'AccountID';  Break}
            'ID3'   {'SteamID3';   Break}
            'ID2'   {'SteamID2';   Break}
            'All'   {'SteamIDSet'; Break}
            '*'     {'SteamIDSet'; Break}
            Default {$Type;        Break}
        }
        If ($NormType -ne $Type) {Write-Log INFO "Normalized target ID type: '$Type' > '$NormType'."; $Type = $NormType}

        [String]$NormFrom = Switch ($From) {
            'ID64'  {'SteamID64'; Break}
            'ID32'  {'AccountID'; Break}
            'ID'    {'AccountID'; Break}
            'ID3'   {'SteamID3';  Break}
            'ID2'   {'SteamID2';  Break}
            Default {$From;       Break}
        }
        If ($NormFrom -ne $From) {Write-Log INFO "Normalized input ID type hint: '$From' > '$NormFrom'."; $From = $NormFrom}

        # Normalize input ID type to AccountID
        If ($From -eq 'Auto') {
            If ($IdString -Match '^\d+$') {
                # Numeric:   Could be SteamID64 or AccountID/SteamID32
                # Heuristic: SteamID64 is >= base; AccountID fits in UInt32.
                Try   {[UInt64]$IdNumeric = $IdString}
                Catch {Throw "Numeric SteamID input '$IdString' is not a valid unsigned integer."}

                If     ($IdNumeric -ge $SteamId64Base)     {$From = 'SteamID64'}
                ElseIf ($IdNumeric -le [UInt32]::MaxValue) {$From = 'AccountID'}
                Else                                       {Throw "Numeric SteamID input '$IdString' is neither a valid SteamID64 nor a UInt32 AccountID/SteamID32."}
            }
            ElseIf ($IdString -Match '^STEAM_\d+:[01]:\d+$')            {$From = 'SteamID2'}
            ElseIf ($IdString -Match '^\[[A-Za-z]:\d+:\d+(?::\d+)?\]$') {$From = 'SteamID3'}
            Else                                                        {Throw "Unable to auto-detect SteamID format from '$IdString'."}

            Write-Log INFO "Auto-detected input ID type: '$From'."
        }

        Try {
            Switch ($From) {
                'SteamID64' {
                    Try   {[UInt64]$Id64 = $IdString}
                    Catch {Throw "{0} '{1}' is not a valid UInt64."}

                    If ($Id64 -lt $SteamId64Base) {Throw "Provided {0} '{1}' is less than the minimum valid {0} value."}

                    [UInt64]$Acc64 = $Id64 - $SteamId64Base
                    If ($Acc64 -gt [UInt32]::MaxValue) {Throw "Derived AccountID '$Acc64' exceeds UInt32 max value and cannot be a standard individual {0}."}

                    [UInt32]$AccountId = $Acc64
                    Break
                }

                'AccountID' {
                    Try   {[UInt32]$IdNumeric = $IdString}
                    Catch {Throw "{0} '{1}' is not a valid UInt32."}

                    [UInt32]$AccountId = $IdNumeric
                    Break
                }

                'SteamID2' {
                    # STEAM_X:Y:Z  => AccountID = Z*2 + Y
                    If ($IdString -NotMatch '^STEAM_(?<Universe>\d+):(?<Y>[01]):(?<Z>\d+)$') {Throw "{0} '{1}' is not in a recognized format (expected STEAM_X:Y:Z)."}

                    [UInt32]$y = $Matches.Y

                    # Z can be large, validate carefully
                    Try   {[UInt64]$z = $Matches.Z}
                    Catch {Throw "{0} '{1}' has an invalid Z component."}

                    [UInt64]$Acc = ($z * 2) + $y
                    If ($Acc -gt [UInt32]::MaxValue) {Throw "{0} '{1}' converts to AccountID '$Acc' which exceeds UInt32 max value."}

                    [UInt32]$AccountId = $Acc
                    Break
                }

                'SteamID3' {
                    # Common individual form: [U:1:<accountid>]
                    # Note: SteamID3 can represent non-user types. Only accepted U here.
                    If ($IdString -NotMatch '^\[(?<Type>[A-Za-z]):(?<Universe>\d+):(?<Id>\d+)(?::(?<Instance>\d+))?\]$') {Throw "{0} '{1}' is not in a recognized format."}
                    [String]$IdType = $Matches.Type
                    If ($IdType -ne 'U') {Throw "{0} '{1}' is type '$IdType'. This function currently supports only individual user IDs (type 'U')."}

                    Try   {[UInt64]$Id = $Matches.Id }
                    Catch {Throw "{0} '{1}' has an invalid account/id component."}

                    If ($Id -gt [UInt32]::MaxValue) {Throw "{0} '{1}' converts to AccountID '$Id' which exceeds UInt32 max value."}

                    [UInt32]$AccountId = $Id
                    Break
                }

                Default {Throw "Unknown input SteamID type '{0}'."}
            }
        }
        Catch {
            Write-Log ERROR ($_.Exception.Message -f $From, $IdString)
            Throw $_
        }
        # =======

        # Derive other representations from AccountID
        [UInt64]$SteamId64 = $SteamId64Base + [UInt64]$AccountId
        [Byte]$Y           = $AccountId % 2
        [UInt32]$Z         = ($AccountId - $Y) / 2

        [PSCustomObject]$AllTypes = [Ordered]@{
            Original  = "$SteamIdInput"
            SteamID64 = "$SteamId64"
            AccountID = "$AccountId"
            SteamID32 = "$AccountId"
            SteamID3  = "[U:1:$AccountId]"
            SteamID2  = "STEAM_0:$($Y):$Z"
        }

        Switch ($Type) {
            'SteamID64'  {Return $SteamId64}
            'AccountID'  {Return $AccountId}
            'SteamID32'  {Return $AccountId}         # SteamID32 == AccountID
            'SteamID3'   {Return "[U:1:$AccountId]"} # Individual user
            'SteamID2'   {Return "STEAM_0:$($Y):$Z"} # Universe 0 is the usual display
            'SteamIDSet' {Return $AllTypes}
            Default      {Throw "Unknown output SteamID type '$Type'."}
        }
    }
    #endregion

    #region Get-SteamUserId
    Function Get-SteamUserId {
        [CmdletBinding()]
        [OutputType([UInt64])]

        Param (
            [IO.DirectoryInfo]$SteamDir = $Global:SteamRoot,
            [Switch]$IncludeName, [Switch]$IncludeAlias
        )

        Write-Log INFO 'Received Steam user directory lookup request.'

        If (!$SteamDir) {
            Write-Log INFO 'No Steam Root provided. Retrieving.'
            [IO.DirectoryInfo]$SteamDir = Get-SteamRootDirectory
        }

        [IO.FileInfo]$LoginUsersVdf = "$SteamDir/config/loginusers.vdf"
        [PSCustomObject]$VdfData    = Import-Vdf -Path $LoginUsersVdf

        [PSCustomObject[]]$UserTimestamps = @()

        ForEach ($SteamId in $VdfData.users.PSObject.Properties.Name) {
            [PSCustomObject]$UserData = $VdfData.users.$SteamId

            $UserTimestamps += [PSCustomObject]@{
                SteamId     = $SteamId
                AccountName = $UserData.AccountName
                PersonaName = $UserData.PersonaName
                Timestamp   = $UserData.Timestamp
            }
        }

        [PSCustomObject]$MostRecent = ($UserTimestamps | Sort-Object -Property Timestamp -Descending)[0]

        If (!$MostRecent) {
            Write-Log ERROR "No most recent Steam user ID found in VDF '$($LoginUsersVdf.Name)'."
            Throw 'No most recent Steam user ID found.'
        }

        [String]$UserName  = $MostRecent.AccountName
        [String]$UserAlias = $MostRecent.PersonaName
        [UInt64]$UserId    = [UInt64]::Parse($MostRecent.SteamId)

        Write-Log INFO "Retrieved data for most recent Steam user '$UserId' ($UserName/$UserAlias) from VDF '$($LoginUsersVdf.Name)'."

        If     ($IncludeName.IsPresent  -And !$IncludeAlias.IsPresent) {Return $UserId, $UserName}
        ElseIf ($IncludeAlias.IsPresent -And !$IncludeName.IsPresent)  {Return $UserId, $UserAlias}
        ElseIf ($IncludeAlias.IsPresent -And $IncludeName.IsPresent)   {Return $UserId, $UserName, $UserAlias}
        Else                                                           {Return $UserId}
    }
    #endregion

    #region Get-SteamLaunchOptions
    Function Get-SteamLaunchOptions {
        [CmdletBinding()]
        [OutputType([String[]], [String])]

        Param (
            [Switch]$Raw,
            [UInt64]$UserSteamId        = $Global:SteamId,
            [IO.DirectoryInfo]$SteamDir = $Global:SteamRoot,
            [String]$AppId              = $Global:GameAppId # Cast GameAppId to String for VDF property access
        )

        Write-Log INFO "Received Steam launch options get request for AppID $AppId."
        
        [UInt32]$SteamId32           = Convert-SteamId $UserSteamId SteamID32
        [IO.FileInfo]$LocalConfigVdf = "$SteamDir/userdata/$SteamId32/config/localconfig.vdf"
        [PSCustomObject]$VdfData     = Import-Vdf -Path $LocalConfigVdf

        [PSCustomObject]$AppConfigs = $VdfData.UserLocalConfigStore.Software.valve.steam.apps
        
        If (!$AppConfigs.PSObject.Properties.Name.Contains($AppId)) {
            Write-Log ERROR "No config for AppID $AppId detected."
            
            If ($Raw.IsPresent) {Return ''}
            Else                {Return @()}
        }
        Write-Log INFO "Config for AppID $AppId detected."
        
        [PSCustomObject]$Config = $AppConfigs.$AppId
        If (!$Config.PSObject.Properties.Name.Contains('LaunchOptions')) {
            Write-Log INFO "A config was found for AppID $AppId but contained no launch options."
            
            If ($Raw.IsPresent) {Return ''}
            Else                {Return @()}
        }

        Write-Log INFO "Retrieved launch options for AppID $($AppId): $($Config.LaunchOptions)"

        If ($Raw.IsPresent) {[String]$LaunchOptions   = $Config.LaunchOptions}
        Else                {[String[]]$LaunchOptions = $Config.LaunchOptions -Split ' (?=-)'}

        Return $LaunchOptions
    }
    #endregion

    #region Get-SteamRootDirectory
    Function Get-SteamRootDirectory {
        [CmdletBinding()]
        [OutputType([IO.DirectoryInfo])]

        Param ()

        If (!$IsWindows) {
            [IO.DirectoryInfo]$LinuxSteamRoot = Find-LinuxSteamRoot

            If (!$LinuxSteamRoot) {
                Write-Log ERROR 'Unable to locate the Steam Root Directory in any known Linux Steam install location.'
                Throw [IO.DirectoryNotFoundException]::New('Unable to locate the Steam Root Directory (looked in ~/.steam/steam, ~/.local/share/Steam, Flatpak and Snap locations).')
            }
            Write-Log INFO "Located Steam Root Directory '$LinuxSteamRoot'."

            Return $LinuxSteamRoot
        }

        [String]$RegKey              = 'HKLM:\SOFTWARE' + ('\', '\WOW6432Node\')[[Environment]::Is64BitOperatingSystem] + 'Valve\Steam'
        [IO.DirectoryInfo]$SteamRoot = Get-ItemPropertyValue $RegKey InstallPath

        If (!$SteamRoot.Exists) {
            Write-Log ERROR "Unable to locate Steam Root Directory in Registry Key '$RegKey'. (Query result: '$SteamRoot')."
            Throw [IO.DirectoryNotFoundException]::New("Unable to locate Steam Root Directory in Registry Key '$RegKey'.")
        }
        Else {Write-Log INFO "Retrieved Steam Root Directory '$SteamRoot' from Registry Key '$RegKey'."}

        Return $SteamRoot
    }
    #endregion

    #region Get-SteamRemoteDirectory
    Function Get-SteamRemoteDirectory {
        [CmdletBinding()]
        [OutputType([IO.DirectoryInfo])]

        Param (
            [IO.DirectoryInfo]$SteamDir = $Global:SteamRoot,
            [UInt64]$UserSteamId        = $Global:SteamId,
            [String]$AppId              = $Global:GameAppId
        )

        Write-Log INFO "Received Steam Remote directory lookup request for AppID '$AppId'."

        If (!$AppId) {
            Write-Log ERROR 'No AppID defined for Steam Remote directory lookup request.'
            Throw 'No AppID defined for Steam Remote directory lookup request.'
        }

        If (!$SteamDir) {
            Write-Log INFO 'No Steam Root Directory defined. Fetching...'
            $SteamDir = Get-SteamRootDirectory
        }

        If (!$UserSteamId) {
            Write-Log INFO 'No User SteamID defined. Fetching...'
            $UserSteamId = Get-SteamUserId
        }

        [UInt32]$SteamId32                 = Convert-SteamId $UserSteamId SteamID32
        [IO.DirectoryInfo]$RemoteDirectory = "$SteamDir/userdata/$SteamId32/$AppId/remote"

        If (!$RemoteDirectory.Parent.Exists) {
            Write-Log INFO "Unable to locate $Global:GameNameShort Steam Remote directory in '$($RemoteDirectory.Parent.Parent)'."
            Return
        }
        If (!$RemoteDirectory.Exists) {
            Write-Log INFO "Unable to locate $Global:GameNameShort Steam Remote directory in '$($RemoteDirectory.Parent)'."
            Return
        }

        Write-Log INFO "Located $Global:GameNameShort Steam Remote directory '$RemoteDirectory'."

        Return $RemoteDirectory
    }
    #endregion

    #region Get-GameDirectory
    Function Get-GameDirectory {
        [CmdletBinding(DefaultParameterSetName = 'Both')]
        [OutputType([IO.DirectoryInfo], [IO.DirectoryInfo[]])]

        Param (
            [Parameter(Mandatory, ParameterSetName = 'GameRoot')][Switch]$Root,
            [Parameter(Mandatory, ParameterSetName = 'Workshop')][Switch]$Workshop,
            [Parameter(Mandatory, ParameterSetName = 'Both')][Switch]$Both,
            [String]$AppId = "$Global:GameAppId",
            [String]$Game  = $Global:GameNameShort
        )

        Switch ($PSCmdlet.ParameterSetName) {
            'GameRoot' {Write-Log INFO "Received $Game ($AppId) Game Root Directory Lookup request."; Break}
            'Workshop' {Write-Log INFO "Received $Game ($AppId) Workshop Directory Lookup request."; Break}
            'Both'     {Write-Log INFO "Received $Game ($AppId) Game Root + Workshop Directory Lookup request."; Break}
            Default    {Throw [Management.Automation.ParameterBindingException]::New("Invalid parameter set name '$_'.")}
        }
        
        [IO.FileInfo]$LibraryVdf = "$Global:SteamRoot/steamapps/libraryfolders.vdf"

        If (!$LibraryVdf.Exists) {
            Write-Log ERROR "Steam Library VDF '$LibraryVdf' does not exist."
            Throw [IO.FileNotFoundException]::New("Steam Library VDF '$LibraryVdf' does not exist.")
        }

        Write-Log INFO "Importing Steam Library VDF '$LibraryVdf' for $Game SteamApps Directory lookup."
        [PSCustomObject]$SteamLibraryData = Import-Vdf -Path $LibraryVdf

        ForEach ($Entry in $SteamLibraryData.libraryfolders.PSObject.Properties.Name) {
            If (!$SteamLibraryData.libraryfolders."$Entry".apps) {Continue}
            If ($SteamLibraryData.libraryfolders."$Entry".apps.PSObject.Properties.Name.Contains($AppId)) {
                [String]$Path                = $SteamLibraryData.libraryfolders."$Entry".path
                [IO.DirectoryInfo]$SteamApps = "$Path/steamapps"
                Break
            }
        }

        If (!$SteamApps.Exists) {
            Write-Log ERROR "Failed to locate $Game SteamApps Directory in Steam Library VDF data. (Segment: '$Path'; Lookup result: '$SteamApps')"
            Write-Log INFO "Restarting Steam may resolve this issue if $Game was recently installed or moved to another install folder."
            Throw [IO.DirectoryNotFoundException]::New("Unable to locate $Game SteamApps Directory in Steam Library VDF data.`nRestarting Steam may resolve this issue if $Game was recently moved or installed.")
        }
        Else {Write-Log INFO "Located $Game SteamApps Directory at: '$SteamApps'."}

        [IO.FileInfo]$AppWorkshopAcf = "$SteamApps/workshop/appworkshop_$AppId.acf"

        #TODO: Add a check for the workshop directory and create it if it doesn't exist. This is needed for new installs of the game that have no workshop items installed yet.

        If (!$AppWorkshopAcf.Exists) {
            Write-Log ERROR "Unable to locate $Game App Workshop ACF '$AppWorkshopAcf'."
            Write-Log INFO "Restarting Steam may resolve this issue if $Game was recently installed or moved to another install folder."
            If (!$Root.IsPresent) {Throw [IO.FileNotFoundException]::New("Unable to locate $Game App Workshop ACF '$AppWorkshopAcf'.`n`nRestarting Steam may resolve this issue if $Game was recently moved or installed.")}
        }

        Write-Log INFO "Importing $Game Workshop data from ACF '$AppWorkshopAcf'."
        [PSCustomObject]$WorkshopData  = Import-Vdf -Path $AppWorkshopAcf
        [IO.DirectoryInfo]$WorkshopDir = "$SteamApps/workshop/content/$AppId"

        If (!$WorkshopDir.Exists) {
            Write-Log ERROR "Unable to locate $Game Workshop Directory '$WorkshopDir'."

            Write-Log INFO "Workshop items installed for $($Game): $($WorkshopData.AppWorkshop.WorkshopItemsInstalled -Join ',')"
            If ([String]::IsNullOrWhiteSpace($WorkshopData.AppWorkshop.WorkshopItemsInstalled)) {
                Write-Log INFO "No Workshop items installed for $Game - Missing Workshop directory is expected."
            
                [Void][IO.Directory]::Create($WorkshopDir)
                Write-Log INFO "Created empty Workshop Directory at '$WorkshopDir'."    
            }
            Else {
                Write-Log ERROR "Unable to locate $Game Workshop Directory '$WorkshopDir'."
                Write-Log INFO "Restarting Steam may resolve this issue if $Game was recently installed or moved to another install folder."
                If (!$Root.IsPresent) {Throw [IO.DirectoryNotFoundException]::New("Unable to locate $Game Workshop Directory '$WorkshopDir'.`n`nRestarting Steam may resolve this issue if $Game was recently moved or installed.")}
            }
        }
        Else {Write-Log INFO "Successfully Located $Game Workshop Direcory at: '$WorkshopDir'."}
        
        # If the user provided -Workshop, return the workshop directory
        If ($Workshop.IsPresent) {Return $WorkshopDir}

        # Otherwise the user must have provided -Root, so we locate and return the game's root/install directory
        [IO.FileInfo]$AppManifestAcf = "$SteamApps/appmanifest_$AppId.acf"

        If (!$AppManifestAcf.Exists) {
            Write-Log ERROR "Unable to locate $Game App Manifest ACF '$AppManifestAcf'."
            If (!$Workshop.IsPresent) {Throw [IO.FileNotFoundException]::New("Unable to locate $Game App Manifest ACF '$AppManifestAcf'.")}
        }
        Else {Write-Log INFO "Performing Game Root Directory Lookup in $Game App Manifest ACF ('$AppManifestAcf')."}

        [String[]]$AppCacheData = Get-FileContent $AppManifestAcf
        ForEach ($Line in $AppCacheData) {If ($Line -Match $InstallDirPattern) {[String]$InstallDir = "$SteamApps/common/$($Matches[0])"; Break}}
        
        [IO.DirectoryInfo]$RootDir = $InstallDir

        If (!$RootDir.Exists) {
            Write-Log ERROR "Unable to locate $Game Game Root Directory '$RootDir'."
            If (!$Workshop.IsPresent) {Throw [IO.DirectoryNotFoundException]::New("Unable to locate $Game Game Root Directory '$RootDir'.")}
        }
        Else {Write-Log INFO "Successfully Located $Game Game Root Directory at '$RootDir'."}

        If ($Root.IsPresent) {Return $RootDir}

        Return [IO.DirectoryInfo[]]@($RootDir, $WorkshopDir)
    }
    #endregion

    #region Get-ProfileUnitFormat
    Function Get-ProfileUnitFormat {
        [CmdletBinding()]
        [OutputType([String])]

        Param ([IO.FileInfo]$Target = $Global:TempProfileUnit)

        Write-Log INFO "Received Format detection request for '$Target'."

        [Collections.Generic.List[Byte]]$UnitData = [IO.File]::ReadAllBytes($Target)
        [String]$UnitFormat                       = ('Text', 'Binary')[$UnitData.Contains([Byte]0)]

        Switch ($UnitFormat) {
            'Binary' {Write-Log INFO "Null-byte detected in '$($Target.Name)' contents. Assuming binary format."; Break}
            'Text'   {Write-Log INFO "No null-bytes detected in '$($Target.Name)' contents. Assuming text format."; Break}
            Default  {
                Write-Log ERROR "Unable to determine format of '$($Target.Name)' - Unexpected format '$UnitFormat'"
                Throw "Unable to determine format of '$($Target.Name)' - Unexpected format '$UnitFormat'"
            }
        }

        Return $UnitFormat
    }
    #endregion

    #region Get-ModData
    Function Get-ModData {
        [CmdletBinding()]
        [OutputType([Hashtable])]

        Param ([String[]]$RawData)

        Write-Log INFO 'Received mod data parse request.'

        If (!$RawData) {Write-Log WARN 'Nothing to parse. Returning empty hashtable.'; Return [Hashtable]@{}}

        [Hashtable]$ParsedData = @{}
        [String[]]$Data        = ($RawData, ($RawData[0] -Split "`n"))[$RawData.Count -eq 1 -And [Char[]]$RawData[0] -Contains "`n"]

        ForEach ($Entry in $Data) {
            If ($Entry -Match '^ active_mods: \d+$') {Continue}

            [String]$Priority               = Switch (($Entry -Split '\[|\]', 3)[1]) {{$_ -As [UInt16] -eq $_} {$_} Default {Continue}}
            [String]$Source, [String]$Name  = Switch ((($Entry -Split '\[\d+\]: ', 2)[-1] -Split '\|', 2).Trim('"')) {{$_ -As [String[]] -eq $_} {$_}}
            $ParsedData["active_$Priority"] = ConvertFrom-ActiveModEntry $Source $Name
        }
        Write-Log INFO "Parsed $($ParsedData.Keys.Count) mod data entries."

        Return $ParsedData
    }
    #endregion

    #region Install-CoreMod
    Function Install-CoreMod {
        # TODO: Not yet implemented
        [CmdletBinding()]

        Param ()

        Return
    }
    #endregion

    #region Read-PlainTextProfileUnit
    Function Read-PlainTextProfileUnit {
        [CmdletBinding()]
        [OutputType([String[]], [String[][]])]

        Param (
            [ValidateSet('Mods', 'Data', 'All')][String]$Return = 'All',
            [Switch]$Raw,
            [Switch]$Direct
        )

        Write-Log INFO 'Received Profile Data request.'

        [Bool]$Parse        = $False
        [String[]]$UnitMods = @()
        [String[]]$UnitData = @()
        [IO.FileInfo]$File  = ($Global:TempProfileUnit, $Global:ProfileUnit)[$Direct.IsPresent]
        Write-Log INFO "$(('Using TempProfileUnit', "'-Direct' specified - Using ProfileUnit")[$Direct.IsPresent]) as source profile ('$File')."

        ForEach ($Line in Get-FileContent $File) {
            If ($Parse -And $Line -Match '^ customization: \d+$') {
                $Parse     = $False
                $UnitData += '<MODLIST_INSERTION_POINT>'
            }
            ElseIf ($Line -Match '^ active_mods: \d+$') {$Parse = $True}

            If ($Parse) {$UnitMods += $Line} Else {$UnitData += $Line}
        }
        Write-Log INFO "Parsed $($UnitMods.Count) active mod entries. Returning $Return."

        If ($Raw.IsPresent) {
            [String]$UnitMods = $UnitMods -Join "`n"
            [String]$UnitData = $UnitData -Join "`n"
        }
        Return (($UnitMods, $UnitData), $UnitMods, $UnitData)[('All', 'Mods', 'Data').IndexOf($Return)]        
    }
    #endregion

    #region Edit-ProfileLoadOrder
    Function Edit-ProfileLoadOrder {
        [CmdletBinding()]
        [OutputType([Void])]

        Param ([IO.FileInfo]$ProfileUnit = $Global:ProfileUnit)

        Write-Log INFO "Received Load order configuration request for '$($ProfileUnit.Name)'."

        Write-Host ("$($UiBox.DoubleV) Configuring load order...".PadRight($Global:UIRowLine.Length - 1) + $UiBox.DoubleV)

        If (Test-GameRunning) {
            Write-Log WARN 'Game is running. Aborted load order configuration.'
            Write-Host -NoNewline "$($UiBox.DoubleV) "
            Write-Host -NoNewline -ForegroundColor Yellow "$Global:GameName must be closed in order to apply load order.".PadRight($Global:UIRowLine.Length - 3)
            Write-Host $UiBox.DoubleV
            Return
        }
        Else {Write-Log INFO 'Profile Unit is clear. Proceeding with load order configuration.'}

        Write-Host -NoNewline "$($UiBox.DoubleV)    "
        Write-Host -NoNewline -ForegroundColor Green "$Global:LoadOrder - $Global:ActiveModsCount active mods".PadRight($Global:UIRowLine.Length - 6)
        Write-Host $UiBox.DoubleV

        Write-Log INFO 'Preparing Profile reconfiguration.'
        [String]$ProfileFormat = Get-ProfileUnitFormat $ProfileUnit

        If ($ProfileFormat -ne 'Text') {
            Write-Host -NoNewline ($UiBox.DoubleV.PadRight($Global:UIRowLine.Length - 1) + $UiBox.DoubleV)
            [Console]::SetCursorPosition(5, [Console]::CursorTop)
            Write-Host -NoNewline ('Decoding profile...'.PadRight(35))
            ConvertTo-PlainTextProfileUnit
            Write-Host -ForegroundColor Green 'OK'
        }

        [String[]]$ProfileMods, [String[]]$ProfileData = Read-PlainTextProfileUnit All -Direct:($ProfileFormat -eq 'Text')
        [String]$RawProfileMods                        = $ProfileMods -Join "`n"
        [UInt16]$ProfileModsCount                      = ($ProfileMods[0] -Split ':', 2)[-1].Trim()

        If ($RawProfileMods -cne $Global:LoadOrderText) {
            Write-Log INFO "Profile Unit mod list does not match active load order ($ProfileModsCount > $Global:ActiveModsCount). Proceeding."

            If ($Global:ProfileBackups) {
                Write-Host -NoNewline ($UiBox.DoubleV.PadRight($Global:UIRowLine.Length - 1) + $UiBox.DoubleV)
                [Console]::SetCursorPosition(5, [Console]::CursorTop)
                Write-Host -NoNewline ('Creating profile backup...'.PadRight(35))
                
                [IO.FileInfo]$Backup = Backup-ProfileUnit

                Write-Host -ForegroundColor Green "OK - $($Backup.Name)"
            }
            Else {Write-Log INFO 'Profile backups are disabled - Skipping profile backup.'}

            Write-Host -NoNewline ($UiBox.DoubleV.PadRight($Global:UIRowLine.Length - 1) + $UiBox.DoubleV)
            [Console]::SetCursorPosition(5, [Console]::CursorTop)
            Write-Host -NoNewline ('Applying load order...'.PadRight(35))
            Write-Log INFO "Applying active load order ($Global:LoadOrder) to profile '$($ProfileUnit.Name)'."

            If ($ProfileFormat -ne 'Text') {ConvertTo-PlainTextProfileUnit -OnFile}
            [String]$ProfileRaw = $ProfileData -Join "`n" -Replace '<MODLIST_INSERTION_POINT>', $Global:LoadOrderText
            Set-Utf8Content $ProfileUnit $ProfileRaw -NoNewline

            Write-Log INFO "Load order applied successfully. $ProfileModsCount > $Global:ActiveModsCount"
            Write-Host -ForegroundColor Green "OK - $ProfileModsCount > $Global:ActiveModsCount"
        }
        Else {
            Write-Log INFO 'Load order already applied.'
            Write-Host -NoNewline ($UiBox.DoubleV.PadRight($Global:UIRowLine.Length - 1) + $UiBox.DoubleV)
            [Console]::SetCursorPosition(5, [Console]::CursorTop)
            Write-Host -ForegroundColor Green 'Already applied'
        }

        Write-Log INFO 'Checking Workshop subscriptions.'
        [Collections.Generic.List[String]]$MissingWorkshopMods = [Collections.Generic.List[String]]::New()
        ForEach ($Item in $Global:LoadOrderData.GetEnumerator()) {
            [Hashtable]$Current = $Item.Value
            If ($Current.Type -ne 'Workshop') {Continue}

            If (!(Test-WorkshopModInstalled $Current.SourcePath)) {

                Write-Log WARN "Missing workshop subscription: $($Current.Name)"
                Write-Host -NoNewline ($UiBox.DoubleV.PadRight($Global:UIRowLine.Length - 1) + $UiBox.DoubleV)
                [Console]::SetCursorPosition(5, [Console]::CursorTop)
                Write-Host -ForegroundColor Yellow ('MISSING WORKSHOP SUBSCRIPTION: ' + $Current.Name)

                $MissingWorkshopMods.Add($Current.SourceName)
            }
            Else {Write-Log INFO "Workshop mod '$($Current.Name)' OK."}
        }
        If ($MissingWorkshopMods) {
            Write-Host -NoNewline ($UiBox.DoubleV.PadRight($Global:UIRowLine.Length - 1) + $UiBox.DoubleV)
            [Console]::SetCursorPosition(2, [Console]::CursorTop)
            Do {[Byte]$UserInput = Read-KeyPress 'Open Workshop item page in Steam? [Y/N]' -Clear} Until ($UserInput -In [Byte[]][Char[]]'YN')
            
            Switch ($UserInput) {
                ([Byte][Char]'Y') {
                    ForEach ($Mod in $MissingWorkshopMods) {
                        Write-Host -NoNewline ($UiBox.DoubleV.PadRight($Global:UIRowLine.Length - 1) + $UiBox.DoubleV)
                        [Console]::SetCursorPosition(2, [Console]::CursorTop)
                        Start-SteamWorkshopPage $Mod
                        [Void](Read-KeyPress 'Press any key to continue...' -Clear)
                    }
                }
                ([Byte][Char]'N') {Break}
            }
        }
    }
    #endregion

    #region Backup-ProfileUnit
    Function Backup-ProfileUnit {
        [CmdletBinding()]
        [OutputType([IO.FileInfo])]

        Param ([IO.FileInfo]$ProfileUnit = $Global:ProfileUnit)

        Write-Log INFO 'Received profile backup request.'

        [String]$Name            = 'profile_' + [DateTime]::Now.ToString('yy-MM-dd_HHmmss')
        [IO.FileInfo]$BackupFile = $Global:ProfileUnit.CopyTo("$Global:ProfilePath/$Name.bak")

        Write-Log INFO "Profile backup created: $($BackupFile.Name)"

        Return $BackupFile
    }
    #endregion

    #region Export-LoadOrder
    Function Export-LoadOrder {
        [CmdletBinding()]
        [OutputType([Void])]

        Param ([IO.FileInfo]$ProfileUnit = $Global:ProfileUnit)

        Write-Log INFO 'Received active load order export request.'

        [IO.FileInfo]$SaveTarget = Get-FilePathByDialog -Save 'Save load order as...' 'Load order file (*.order)|*.order|All files (*.*)|*.*' 'MyLoadOrder.order'

        #TODO: Implement checks for successful export
        If (![String]::IsNullOrWhiteSpace($SaveTarget)) {
            Try {
                Write-Log INFO "Preparing active profile ('$Global:ActiveProfileName') for load order export."
                [String]$ProfileFormat = Get-ProfileUnitFormat $ProfileUnit

                If ($ProfileFormat -ne 'Text') {ConvertTo-PlainTextProfileUnit}

                [String]$ProfileMods = Read-PlainTextProfileUnit Mods -Raw -Direct:($ProfileFormat -eq 'Text')
                Write-Log INFO "Writing load order of $(($ProfileMods -Split "`n").Count) mods to '$SaveTarget'."
                Set-Utf8Content $SaveTarget $ProfileMods -NoNewline

                Write-Log INFO 'Verifying export.'
                [String]$SavedData           = Get-FileContent $SaveTarget -Raw
                [String[]]$FormatTestResults = Test-LoadOrderFormat $SavedData -ContinueOnError -ReturnInfo

                If ($FormatTestResults)          {Throw "$($FormatTestResults -Join "`n")"}
                If ($SavedData -ne $ProfileMods) {Throw 'Failed to export load order'}

                Write-Log INFO "Load order for active profile '$Global:ActiveProfileName' successfully exported to '$SaveTarget'"
                Show-MessageBox "Success!`n`nExported load order from active profile `"$Global:ActiveProfileName`"`nto:`n$SaveTarget" 'Export successful' -Icon Information
            }
            Catch {
                Write-Log ERROR "An error occurred while exporting the load order of profile '$Global:ActiveProfileName': $($_.Exception.Message)"
                Format-AndExportErrorData $_
                Show-MessageBox "An error occurred while exporting the load order from profile`n`"$Global:ActiveProfileName`"`n$($_.Exception.Message)" 'Export failed' -Icon Error
            }
        }
    }
    #endregion

    #region Move-SelfToModDirectory
    Function Move-SelfToModDirectory {
        [CmdletBinding()]
        [OutputType([Bool])]

        Param ()

        Write-Log INFO 'Received self-move request.'

        #TODO: This is broken. Fix it, OR - make the script work from any directory?

        [IO.DirectoryInfo]$SelfPath = $MyInvocation.MyCommand.Path
        [String]$SelfName           = [IO.Path]::GetFileName($SelfPath)
        [IO.FileInfo]$ModPath       = "$Global:GameModDirectory/$SelfName"

        Try {
            If (!$ModPath.Exists) {
                $SelfPath.MoveTo($ModPath)
                Write-Log INFO "Successfully moved self ('$SelfPath/$SelfName') to mod directory '$ModPath'"
            }
        
            [Console]::SetCursorPosition(1, 10)
            Write-HostX 1 -Color Yellow (' ' * [Math]::Max(0, [Console]::BufferWidth - 1))

            [Console]::SetCursorPosition(1, 10)
            Write-Host -ForegroundColor Black -BackgroundColor Yellow (' ' * [Math]::Max(0, [Console]::BufferWidth - 1))

            Write-Log INFO 'Executing script from new directory.'
            If ($IsWindows) {Start-Process (Get-Process -Id $Pid).MainModule.ModuleName -ArgumentList "-ExecutionPolicy Bypass -File `"$ModPath`""}
            Else {
                # No new console window can be assumed on Linux - run the relocated script in the current terminal and wait for it
                & ([Environment]::ProcessPath) -NoProfile -File $ModPath.FullName
            }

            Write-Log INFO 'Exiting session.'
            Return $True
        }
        Catch {
            Write-Log ERROR "Failed to move self to mod directory: $($_.Exception.Message)"
            Return $False
        }
    }
    #endregion

    #region Import-LoadOrder
    Function Import-LoadOrder {
        [CmdletBinding()]
        [OutputType([IO.FileInfo], [String])]

        Param ()

        Write-Log INFO 'Received load order import request.'

        Write-Log INFO 'Displaying file selection dialog.'
        [IO.FileInfo]$InFile = Get-FilePathByDialog -Open 'Import load order' 'Load order file (*.order)|*.order|All files (*.*)|*.*'
        Clear-Host

        If ($InFile) {
            Write-Log INFO "File '$InFile' selected for import."
            Return $InFile
        }
        Else {
            Write-Log INFO 'No file selected for import. Selecting current load order for import.'
            Return $Global:LoadOrder
        }
    }
    #endregion

    #region Select-Profile
    Function Select-Profile {
        [CmdletBinding()]
        [OutputType([String])]

        Param ([Switch]$AllowEsc)

        Write-Log INFO 'Received profile selection request.'

        [IO.DirectoryInfo]$LocalProfilesRoot = "$Global:GameRootDirectory/profiles"
        [IO.DirectoryInfo]$CloudProfilesRoot = "$Global:GameCloudRootDirectory/profiles"
        [String[]]$AllProfiles               = @()

        If ($LocalProfilesRoot.Exists) {
            Write-Log INFO "Retrieving local profiles from '$LocalProfilesRoot'."
            [String[]]$LocalProfiles = $LocalProfilesRoot.EnumerateDirectories().Name | Sort-Object Length
            $AllProfiles            += $LocalProfiles
            Write-Log INFO "Retrieved $($AllProfiles.Count) local profiles."
        }

        If ($CloudProfilesRoot.Exists) {
            Write-Log INFO "Retrieving Steam Cloud-enabled profiles from '$CloudProfilesRoot'."
            [String[]]$CloudProfiles = $CloudProfilesRoot.EnumerateDirectories().Name | Sort-Object Length | ForEach-Object {"CLOUD:$_"}
            $AllProfiles            += $CloudProfiles
            Write-Log INFO "Retrieved $($CloudProfiles.Count) Steam Cloud-enabled profiles."
        }

        Write-Log INFO 'Displaying profile selection menu.'

        Clear-Host
        Write-Host ' SELECT PROFILE'
        Write-Host ($Global:UiLine * [Console]::BufferWidth)

        If (!$AllProfiles) {
            Write-Log WARN 'No profiles detected. Aborting profile selection.'
            Throw 'No profiles detected! Create a profile before proceeding.'
        }
        If ($AllProfiles.Count -eq 1) {
            Set-ActiveProfile $AllProfiles[0]
            [String]$ProfileName = Convert-ProfileFolderName $AllProfiles[0]

            Write-Log INFO "Singular profile detected. Profile '$($AllProfiles[0])' ($ProfileName) automatically applied as active profile."
            Write-Host -ForegroundColor Green "$Global:GameNameShort Profile '$ProfileName' was automatically selected as the active profile."
            Start-Sleep 2

            Return $AllProfiles[0]
        }

        [UInt16]$LongestDir      = ($AllProfiles[-1] -Replace '^CLOUD:', '').Length + 3
        [Byte]$Selected          = (0, $AllProfiles.IndexOf($Global:ActiveProfile))[$Global:ActiveProfile -In $AllProfiles]
        [String]$PreviousProfile = $Global:ActiveProfile

        Write-Host ('    ' + 'Type'.PadRight(8) + 'Folder'.PadRight($LongestDir) + 'Profile Name')
        Write-Host ('    ' + ($Global:UiLine * 4).PadRight(8) + ($Global:UiLine * 6).PadRight($LongestDir) + ($Global:UiLine * 12))
        [Management.Automation.Host.Coordinates]$StartPos = $Host.UI.RawUI.CursorPosition

        Do {
            $Host.UI.RawUI.CursorPosition = $StartPos
            [Byte]$Iteration              = 0

            ForEach ($Directory in $AllProfiles) {
                [String]$Name     = Convert-ProfileFolderName $Directory
                [String]$RawName  = $Directory -Replace '^CLOUD:', ''
                [Bool]$IsSelected = $Iteration -eq $Selected
                [Bool]$IsActive   = $Directory -eq $PreviousProfile

                Write-Host -NoNewline ' '
                Write-HostX 0 -Color (('DarkGray', 'DarkGreen')[$IsActive], 'Green')[$IsSelected] (' ' + ('   ', '>> ')[$IsSelected] + ('Local', 'Cloud')[$Directory.StartsWith('CLOUD:')].PadRight(8) + $RawName.PadRight($LongestDir) + "$Name ") -Newline
                $Iteration++
            }
            Write-Ansi "`n * Use the <cyan>[UP]</cyan> and <cyan>[DOWN]</cyan> keys to select an $Global:GameNameShort profile.`n   Press <cyan>[ENTER]</cyan> to confirm your selection" -NoNewline

            If ($AllowEsc.IsPresent) {Write-Ansi ", or <cyan>[ESC]</cyan> to cancel."}
            Else {Write-Host '.'}

            [String]$SelectedProfile = $AllProfiles[$Selected]

            Do {
                [Bool]$UpdateSelection = $False
                Switch (Read-KeyPress) {
                    13 { # [ENTER]
                        Clear-Host
                        If ($SelectedProfile -ne $PreviousProfile) {
                            Set-ActiveProfile $SelectedProfile
                            Return $SelectedProfile
                        }
                        Return
                    }
                    27 { # [ESC]
                        If (!$AllowEsc.IsPresent) {Continue}
                        Clear-Host
                        Return
                    }
                    38 { # [UP]
                        If ($Selected -gt 0) {$Selected--} Else {Invoke-Beep}
                        $UpdateSelection = $True
                        Break
                    }
                    40 { # [DOWN]
                        If ($Selected -lt $AllProfiles.Count - 1) {$Selected++} Else {Invoke-Beep}
                        $UpdateSelection = $True
                        Break
                    }
                    Default {Continue}
                }
            } Until ($UpdateSelection)
        } While ($True)
    }
    #endregion

    #region Get-ActiveProfile
    Function Get-ActiveProfile {
        [CmdletBinding()]
        [OutputType([String])]

        Param ()

        Write-Log INFO 'Received active profile request.'

        [UInt16]$TargetIndex   = ($Global:DataIndices.ActiveProfile.Index, $Global:DataIndices.ActiveAtsProfile.Index)[$Global:TargetGame -eq 'ATS']
        [String]$StoredProfile = Read-EmbeddedValue $TargetIndex

        If ($StoredProfile) {
            [String]$Trimmed           = $StoredProfile -Replace '^CLOUD:', ''
            [String]$StoredProfileRoot = If ($StoredProfile.StartsWith('CLOUD:')) {"$Global:GameCloudRootDirectory/profiles/$Trimmed"} Else {"$Global:GameRootDirectory/profiles/$Trimmed"}
            Write-Log INFO "Mapped active profile '$StoredProfile' to path '$StoredProfileRoot'."
        }

        If ($StoredProfile -eq '***GAME_PROFILE_PLACEHOLDER***' -Or [String]::IsNullOrWhiteSpace($StoredProfile) -Or ![IO.Directory]::Exists($StoredProfileRoot)) {
            Write-Log WARN 'Active profile is invalid or missing. Prompting profile selection.'
            $StoredProfile = Select-Profile
        }
        
        Return $StoredProfile
    }
    #endregion

    #region Set-ActiveProfile
    Function Set-ActiveProfile {
        [CmdletBinding()]
        [OutputType([Void])]

        Param ([Parameter(Mandatory)][String]$Directory)

        Write-Log INFO 'Received active profile change request.'

        [UInt16]$TargetIndex = ($Global:DataIndices.ActiveProfile.Index, $Global:DataIndices.ActiveATSProfile.Index)[$Global:TargetGame -eq 'ATS']
        If ($Directory -ne $Global:ActiveProfile) {
            Write-EmbeddedValue $TargetIndex $Directory
            Write-Log INFO "Active profile changed from '$Global:ActiveProfile' to '$Directory'. Executing script restart routine."

            $Global:ScriptRestart = $True
            [Void]$Global:ScriptRestart
        }
    }
    #endregion

    #region Start-SteamWorkshopPage
    Function Start-SteamWorkshopPage {
        [CmdletBinding()]
        [OutputType([Void])]

        Param ([Parameter(Mandatory)][String]$FileId)

        Open-External "steam://url/CommunityFilePage/$FileId"

        Write-Log INFO "Opened Steam Workshop page for '$FileId'."
    }
    #endregion

    #region Show-LandingScreen
    Function Show-LandingScreen {
        [CmdletBinding()]
        [OutputType([Void])]
        
        Param ([UInt16]$Timeout = 3)

        Write-Host ($Global:UiLine * [Console]::BufferWidth)
        Write-Host "`n$Global:UiTab$($Global:ScriptDetails.Title)`n"
        Write-Host "$Global:UiTab$($Global:ScriptDetails.Version), Updated $($Global:ScriptDetails.VersionDate)"
        Write-Host "$Global:UiTab$($Global:ScriptDetails.Copyright) - $($Global:ScriptDetails.Author)`n"

        [Void](Read-KeyPress ' Continuing in <n> seconds. Press any key to skip...' -TimerAt '<n>' -Timeout $Timeout -Clear)
    }
    #endregion

    #region Invoke-Menu
    Function Invoke-Menu {
        [CmdletBinding()]
        [OutputType([String])]

        Param ([Switch]$Saved)

        Write-Log INFO 'Received menu display request.'
        
        [Byte]$UiLineWidth      = 100
        [String]$SetAndContinue = '; Update-ProtectedVars; $Save = $False; Continue'
        [String]$OrderRunText   = 'Update' # Active mods'
        [String]$AllRunText     = 'Update' # All mods'
        If ($Global:ValidateMods) {
            $OrderRunText += ' & validate'
            $AllRunText   += ' & validate'
        }
        $OrderRunText += ' active mods'
        $AllRunText   += ' all mods'
        If ($Global:ValidateInstall) {
            $OrderRunText += ' + verify integrity'
            $AllRunText   += ' + verify integrity'
        }
        If ($Global:DeleteDisabled)  {$OrderRunText += " + delete $Global:DdSel inactive mods"}
        If ($Global:NoProfileConfig) {
            $OrderRunText += ' + skip load order config'
            $AllRunText   += ' + skip load order config'
        }
        If ($Global:StartGame) {
            $OrderRunText += " + launch $Global:GameNameShort"
            $AllRunText   += " + launch $Global:GameNameShort"
        }
        [Byte]$ActiveDataPadding = ("Active $Global:GameNameShort profile: ", 'Active load order: ' | Sort-Object Length)[-1].Length
        [String]$UiSeparator     = $Global:UiTab + $Global:UiLine * $UiLineWidth
        [Console]::SetCursorPosition(0, 0)
        Write-Log INFO 'Formatted menu entries and options.'

        Write-Log INFO 'Displaying menu header.'

        [String]$MenuHeadTxt = "    $($Global:ScriptDetails.Title)   $($Global:ScriptDetails.Version)"
        $MenuHeadTxt         = $MenuHeadTxt + (' ' * ($UiSeparator.Length - $MenuHeadTxt.Length))
        Write-Ansi " <Cyan><BBlu>$MenuHeadTxt" -Indent 1

        Write-HostFancy $UiSeparator

        Write-Ansi ("`n$Global:UiTab" + "Active $Global:GameNameShort profile: ".PadRight($ActiveDataPadding) + "<Green>$Global:ActiveProfileName<R>")
        
        Write-Ansi ("$Global:UiTab" + 'Active load order: '.PadRight($ActiveDataPadding) + "<Green>$Global:LoadOrder<R>")

        Write-HostFancy "`n$UiSeparator`n"

        Write-HostFancy " $Global:UiTab[PGUP]    Show $(('secondary', 'primary')[$Global:MenuToggle]) menu options" -Fg ('DarkCyan', 'White')[$Global:MenuToggle]
        
        If (!$Global:MenuToggle) {
            Write-Log INFO 'Displaying primary menu options.'

            Write-HostFancy "`n$UiSeparator`n"

            Write-HostFancy " $Global:UiTab[1]       Launch $Global:GameName upon completion`n" -Fg ([Console]::ForegroundColor, 'Green')[$Global:StartGame]
            #TODO: TSSE functionality is deprecated and will be removed in a future release. Remove this option from the menu.
            Write-HostFancy " $Global:UiTab[$((' ', 2)[0])]       Launch TSSE with $Global:GameName    [UNUSED]" -Fg ('DarkGray', ([Console]::ForegroundColor, 'Green')[0])[0]

            Write-HostFancy "`n$UiSeparator`n"

            Write-HostFancy " $Global:UiTab[3]       Delete$((' managed', ' ALL', ' managed')[$Global:DdSel]) mods not in the active load order ([TAB] will override this option)`n" -Fg ([Console]::ForegroundColor, 'DarkGray')[$Global:OfflineMode]
            Write-HostFancy " $Global:UiTab[4]       Verify game file integrity (Forces Steam Workshop mod updates)`n"
            Write-HostFancy " $Global:UiTab[5]       Skip profile load order configuration ([SPACE] will override this option)" -Fg ([Console]::ForegroundColor, 'DarkGray')[$Global:OfflineMode]
           
            Write-HostFancy "`n$UiSeparator`n"

            Write-HostFancy " $Global:UiTab[6]       Save current options $(('', '[SAVED]')[$Saved.IsPresent])" -Fg ([Console]::ForegroundColor, 'Green')[$Saved.IsPresent]

            Write-HostFancy "`n$UiSeparator`n"

            Write-HostFancy " $Global:UiTab[7]       Export load order from active profile`n"
        }
        Else {
            Write-Log INFO 'Displaying secondary menu options.'

            Write-HostFancy "`n$UiSeparator`n" -Fg DarkCyan

            Write-HostFancy "      $Global:UiTab[1]       Switch to $(('ETS2', 'ATS')[$Global:GameNameShort -eq 'ETS2']) mode`n" -Fg DarkCyan

            Write-HostFancy "      $Global:UiTab[2]       Change repository URL`n" -Fg DarkCyan
            Write-HostFancy "      $Global:UiTab[3]       $(('Enable', 'Disable')[$Global:ProfileBackups]) automatic profile backups" -Fg DarkCyan

            Write-HostFancy "`n$UiSeparator`n" -Fg DarkCyan

            Write-HostFancy "      $Global:UiTab[4]       $(('Enable', 'Disable')[$Global:LogRetention]) log retention`n" -Fg DarkCyan
            Write-HostFancy "      $Global:UiTab[5]       Set log retention time (Current: $(("$Global:LogRetentionDays days", 'Retain most recent only')[$Global:LogRetentionDays -eq 0]))" -Fg ('DarkGray', 'DarkCyan')[$Global:LogRetention]
            
            Write-HostFancy "`n$UiSeparator`n" -Fg DarkCyan

            Write-HostFancy "      $Global:UiTab[6]       Set draw frequency for transfer rate display (Current: $Global:DrawFrequency ms)" -Fg DarkCyan

            Write-HostFancy "`n$UiSeparator`n" -Fg DarkCyan

            Write-HostFancy "      $Global:UiTab[7]       $(('Enable', 'Disable')[$Global:ValidateMods]) mod validation on update`n" -Fg DarkCyan
        }

        Write-HostFancy " $Global:UiTab[8]       Import custom load order"

        Write-HostFancy "`n$UiSeparator`n"

        Write-HostFancy " $Global:UiTab[9]       Change load order`n" -Fg ([Console]::ForegroundColor, 'DarkGray')[$Global:OfflineMode]
        Write-HostFancy " $Global:UiTab[0]       Change profile"

        Write-HostFancy "`n$UiSeparator`n"

        Write-HostFancy " $Global:UiTab[ESC]     Exit"

        Write-HostFancy "`n$UiSeparator`n"

        Write-HostFancy " $Global:UiTab[SPACE]   Configure profile load order ONLY`n"
        Write-HostFancy " $Global:UiTab[ENTER]   $OrderRunText" -Fg ([Console]::ForegroundColor, 'DarkGray')[$Global:OfflineMode]
        Write-HostFancy " $Global:UiTab[TAB]     $AllRunText" -Fg ([Console]::ForegroundColor, 'DarkGray')[$Global:OfflineMode]
        Write-HostFancy "`n$UiSeparator"

        If ($Global:DeleteDisabled) {Write-HostFancy "`n   $($Global:UiTab)WARNING: Deleted mods must be reaquired if reactivated in the future." -Fg Yellow}

        While ($True) {
            [Byte]$Choice = Read-KeyPress
            # KEY    CODE  DESCRIPTION
            # PGUP  / 33 - Toggle primary/secondary menu
            #--------------------- PRIMARY MENU
            # TAB   / 9  - Execute (Update all mods)
            # ENTER / 13 - Execute (Update based on load order only)
            # ESC   / 27 - Exit
            # SPACE / 32 - No update (load order only)
            # 0     / 48 - Change profile
            # 1     / 49 - Start game
            # 2     / 50 - XXXXXXXXXXXXXXXXX [UNUSED]
            # 3     / 51 - Delete inactive mods
            # 4     / 52 - Validate install
            # 5     / 53 - Skip load order config
            # 6     / 54 - Save options
            # 7     / 55 - Export load order
            # 8     / 56 - Import load order
            # 9     / 57 - Change load order
            #--------------------- SECONDARY MENU
            # 1     / 49 - Switch target game
            # 2     / 50 - Set Repository URL
            # 3     / 51 - Toggle auto backups
            # 4     / 52 - Toggle log retention
            # 5     / 53 - Set log retention time
            # 6     / 54 - Set draw frequency
            # 7     / 55 - Toggle mod validation on update
            Switch ($Choice) {
                33 { # [PGUP]
                    Write-Log INFO "$_ : [PGUP] ('Toggle primary/secondary menu') selected."
                    Return '$Global:MenuToggle = !$Global:MenuToggle' + $SetAndContinue
                }
                9 { # [TAB]
                    Write-Log INFO "$_ : [TAB] ('Execute (Update all)') selected."
                    If ($Global:OfflineMode) {Write-Log WARN "Aborted: Choice invalid in offline mode."; Break}
                    Return '$Global:UpdateAll = $True; Update-ProtectedVars; Break'
                }
                13 { # [ENTER]
                    Write-Log INFO "$_ : [ENTER] ('Execute (Update active)') selected."
                    If ($Global:OfflineMode) {Write-Log WARN "Aborted: Choice invalid in offline mode."; Break}
                    Return 'Break'
                }
                27 { # [ESC]
                    Write-Log INFO "$_ : [ESC] ('Exit') selected."
                    Return 'Exit'
                }
                32 { # [SPACE]
                    Write-Log INFO "$_ : [SPACE] ('Configure load order only') selected."
                    If ($Global:OfflineMode) {Write-Log WARN "Aborted: Choice invalid in offline mode."; Break}
                    Return '$Global:NoUpdate = $True; Update-ProtectedVars; Break'
                }
                48 { # [0]
                    If (!$Global:MenuToggle) {
                        Write-Log INFO "$_ : [0] ('Change profile') selected."
                        If (!(Select-Profile -AllowEsc)) {Return 'Continue'}
                        Else {Return 'Unprotect-Variables; $GLOBAL:ScriptRestart = $True; Return "Menu"'}
                    }
                    Else {Write-Log WARN "Aborted: No action for '$_' in secondary menu."; Break}
                }
                49 { # [1]
                    If (!$Global:MenuToggle) {
                        Write-Log INFO "$_ : [1] ('Start game') selected."
                        Return '$Global:StartGame = !$Global:StartGame' + $SetAndContinue
                    }
                    Else {
                        Write-Log INFO "$_ : [1] ('Switch target game') selected."
                        Return [String](@(
                            '$Global:TargetGame = ("ATS", "ETS2")[$Global:TargetGame -eq "ATS"]',
                            'Write-EmbeddedValue $Global:DataIndices.TargetGame.Index $Global:TargetGame',
                            'Unprotect-Variables',
                            '$Global:ScriptRestart = $True',
                            'Return "Menu"'
                        ) -Join '; ')
                    }
                }
                50 { # [2]
                    If (!$Global:MenuToggle) {
                        Write-Log INFO "$_ : [2] ('XXXXXXXXXXXXXXXXX [UNUSED]') selected."
                        Return '$Null = $Null' + $SetAndContinue
                    }
                    Else {
                        Write-Log INFO "$_ : [2] ('Set Repository URL') selected."
                        Return '$Global:RepositoryUrl, $Global:RepositoryInfo, $_X = Set-RepositoryUrl -AllowCancel' + $SetAndContinue
                    }
                }
                51 { # [3]
                    If (!$Global:MenuToggle) {
                        Write-Log INFO "$_ : [3] ('Delete inactive mods') selected."
                        If ($Global:OfflineMode) {Write-Log WARN "Aborted: Choice invalid in offline mode."; Break}
                        Return '$Global:DdSel = ([Int]$Global:DdSel + 1) % 3; $Global:DeleteDisabled = [Int]$Global:DdSel -ne 0;' + $SetAndContinue
                    }
                    Else {
                        Write-Log INFO "$_ : [3] ('Toggle auto backups') selected."
                        Return '$Global:ProfileBackups = !$Global:ProfileBackups' + $SetAndContinue
                    }
                }
                52 { # [4]
                    If (!$Global:MenuToggle) {
                        Write-Log INFO "$_ : [4] ('Validate install') selected."
                        Return '$Global:ValidateInstall = !$Global:ValidateInstall' + $SetAndContinue
                    }
                    Else {
                        Write-Log INFO "$_ : [4] ('Toggle log retention') selected."
                        Return '$Global:LogRetention = !$Global:LogRetention' + $SetAndContinue
                    }
                }
                53 { # [5]
                    If (!$Global:MenuToggle) {
                        Write-Log INFO "$_ : [5] ('Skip load order config') selected."
                        If ($Global:OfflineMode) {Write-Log WARN "Aborted: Choice invalid in offline mode."; Break}
                        Return '$Global:NoProfileConfig = !$Global:NoProfileConfig' + $SetAndContinue
                    }
                    Else {
                        Write-Log INFO "$_ : [5] ('Set log retention time') selected."
                        Return '$Global:LogRetentionDays = Set-LogRetentionTime' + $SetAndContinue
                    }
                }
                54 { # [6]
                    If (!$Global:MenuToggle) {
                        Write-Log INFO "$_ : [6] ('Save options') selected."
                        Return 'Write-AllEmbeddedValues; $Save = $True; Continue'
                        Write-AllEmbeddedValues
                    }
                    Else {
                        Write-Log INFO "$_ : [6] ('Set draw frequency') selected."
                        Return '$Global:DrawFrequency = Set-DrawFrequency' + $SetAndContinue
                    }
                }
                55 { # [7]
                    If (!$Global:MenuToggle) {
                        Write-Log INFO "$_ : [7] ('Export load order') selected."
                        Return 'Export-LoadOrder; Continue'
                        Export-LoadOrder
                    }
                    Else {
                        Write-Log INFO "$_ : [7] ('Toggle mod validation on update') selected."
                        Return '$Global:ValidateMods = !$Global:ValidateMods' + $SetAndContinue
                    }
                }
                56 { # [8]
                    If (!$Global:MenuToggle) {
                        Write-Log INFO "$_ : [8] ('Import load order') selected."
                        Return '$Global:LoadOrder = Set-ActiveLoadOrder (Import-LoadOrder)' + $SetAndContinue
                        Import-LoadOrder
                    }
                    Else {Write-Log WARN "Aborted: No action for '$_' in secondary menu."; Break}
                }
                57 { # [9]
                    If (!$Global:MenuToggle) {
                        Write-Log INFO "$_ : [9] ('Change load order') selected."
                        If ($Global:OfflineMode) {Write-Log WARN "Aborted: Choice invalid in offline mode."; Break}
                        Return '$Global:LoadOrder = Set-ActiveLoadOrder (Select-LoadOrder)' + $SetAndContinue
                        Select-LoadOrder
                        Set-ActiveLoadOrder
                    }
                    Else {Write-Log WARN "Aborted: No action for '$_' in secondary menu."; Break}
                }
                Default {Write-Log INFO "Invalid menu choice: '$_'"; Break} # Invalid choice
            }
            Invoke-Beep
        }
    }
    #endregion

    #region Save-RepositoryUrl
    Function Save-RepositoryUrl {
        [CmdletBinding()]
        [OutputType([Object[]])]

        Param (
            [Parameter(Mandatory, Position = 0)][String]$NewUrl,
            [Parameter(Mandatory, Position = 1)][PSCustomObject]$RepositoryInfo
        )

        Write-EmbeddedValue $Global:DataIndices.RepositoryUrl.Index $NewUrl
        Write-Log INFO "Repository URL set to '$NewUrl'"

        Try {
            Switch ($RepositoryInfo | ConvertTo-Json -Compress) {
                {[String]::IsNullOrWhiteSpace($_)} {Throw 'No repository data.'}
                Default                            {[String]$OfflineData = $_; Break}
            }
            Write-EmbeddedValue $Global:DataIndices.OfflineData.Index $OfflineData
            Write-Log INFO "Updated offline repository information: $OfflineData"
            [String]$CacheUpdate = 'OK'
        }
        Catch {[String]$CacheUpdate = $_.Exception.Message}

        Return $NewUrl, $RepositoryInfo, $CacheUpdate
    }
    #endregion

    #region Read-RepositoryUrlTerminal
    Function Read-RepositoryUrlTerminal {
        # Terminal replacement for the Windows Forms repository URL dialog
        [CmdletBinding()]
        [OutputType([Object[]])]

        Param ()

        [String]$Message = ''

        While ($True) {
            Clear-Host
            Write-Host ($Global:ScriptDetails.ShortTitle + ' - Set Repository URL')
            Write-Host ($Global:UiLine * [Console]::BufferWidth)
            Write-Host 'Enter the mod repository URL. Leave empty to cancel.'
            Write-Host

            If ($Message) {Write-Host -ForegroundColor Red $Message; Write-Host}

            Write-Log INFO 'Displaying Repository URL terminal prompt.'
            [String]$Url = (Read-HostX 'Repository URL').Trim()

            If ([String]::IsNullOrWhiteSpace($Url)) {Clear-Host; Return}

            Write-Log INFO "Repository URL input received: '$Url'. Validating."
            Try {
                [PSCustomObject]$Info = Get-RepositoryInfo -RepoUrl $Url -EA 1
                Clear-Host
                Return $Url, $Info
            }
            Catch {
                Write-Log ERROR "Invalid repository URL: $($_.Exception.Message)."
                [String]$Message = 'No valid repository found for the provided URL. Please try again.'
            }
        }
    }
    #endregion

    #region Set-RepositoryUrl
    Function Set-RepositoryUrl {
        [CmdletBinding()]
        [OutputType([Object[]])]

        Param ([Switch]$AllowCancel)

        Write-Log INFO 'Received Repository URL set request.'

        If (!$IsWindows) {
            [Object[]]$TerminalResult = @(Read-RepositoryUrlTerminal)

            If ($TerminalResult.Count -lt 2) {
                Write-Log INFO 'Repository URL input cancelled by user.'
                If ($AllowCancel.IsPresent) {Return $Global:RepositoryUrl, $Global:RepositoryInfo, 'Cancelled by user.'}
                Wait-WriteAndExit 'Cannot continue without a valid repository URL.'
            }
            Return (Save-RepositoryUrl $TerminalResult[0] $TerminalResult[1])
        }

        [IntPtr]$ParentHwnd = (Get-Process -Id $Pid).MainWindowHandle
        If ($ParentHwnd -eq [IntPtr]::Zero) {$ParentHwnd = [WindowsAPI]::GetForegroundWindow()}

        [Windows.Forms.NativeWindow]$Owner = [Windows.Forms.NativeWindow]::new()
        $Owner.AssignHandle($ParentHwnd)

        [Windows.Forms.Form]$RepositoryUrlForm = @{
            Text          = $Global:ScriptDetails.ShortTitle + ' - Set Repository URL'
            Size          = [Drawing.Size]::New(400, 150)
            StartPosition = [Windows.Forms.FormStartPosition]::CenterParent
            ShowInTaskbar = $False
        }
        [Windows.Forms.Label]$Label = @{
            Text     = 'Enter mod repository URL:'
            AutoSize = $True
            Location = [Drawing.Point]::New(10, 5)
            Font     = [Drawing.Font]::New('Segoe UI', 10)
        }
        $RepositoryUrlForm.Controls.Add($Label)

        [Windows.Forms.TextBox]$TextBox = @{
            Size     = [Drawing.Size]::New(300, 20)
            Location = [Drawing.Point]::New(10, 30)
        }
        $RepositoryUrlForm.Controls.Add($TextBox)
        $TextBox.Add_GotFocus({
            If ($TextBox.Text -eq 'Repository URL') {
                $TextBox.Text      = ''
                $TextBox.ForeColor = [Drawing.Color]::Black
            }
        })
        $TextBox.Add_LostFocus({
            If ([String]::IsNullOrWhiteSpace($TextBox.Text)) {
                $TextBox.Text      = 'Repository URL'
                $TextBox.ForeColor = [Drawing.Color]::Gray
            }
        })

        [Windows.Forms.Button]$OkButton = @{
            Text         = 'OK'
            Location     = [Drawing.Point]::New(100, 80)
            DialogResult = [Windows.Forms.DialogResult]::OK
        }
        $RepositoryUrlForm.Controls.Add($OkButton)

        [Windows.Forms.Button]$CancelButton = @{
            Text         = 'Cancel'
            Location     = [Drawing.Point]::New(280, 80)
            DialogResult = [Windows.Forms.DialogResult]::Cancel
        }
        $RepositoryUrlForm.Controls.Add($CancelButton)

        [Windows.Forms.Button]$TestButton = @{
            Text     = 'Test'
            Size     = [Drawing.Size]::New(75, 25)
            Location = [Drawing.Point]::New(190, 80)
        }
        $RepositoryUrlForm.Controls.Add($TestButton)
        $TestButton.Add_Click({
            [String]$TestUrl = $TextBox.Text
            Write-Log INFO "Repository URL test initiated for '$TestUrl'. Validating."
            Try   {
                [Void](Get-RepositoryInfo -RepoURL $TestUrl -EA 1)
                Write-Log INFO "Repository URL test successful."
                [Void][Windows.MessageBox]::Show("A valid repository was found for the provided URL.`nYou may now press 'OK' to set this URL.", 'Valid repository URL', 0, 64)
            }
            Catch {
                Write-Log ERROR "Repository URL test failed: $($_.Exception.Message)."
                [Void][Windows.MessageBox]::Show("No valid repository found for the provided URL.`nPlease try again.", 'Invalid repository URL', 0, 16)
            }
        })

        $RepositoryUrlForm.AcceptButton = $OkButton
        $RepositoryUrlForm.CancelButton = $CancelButton

        [Void]$RepositoryUrlForm.Add_Shown({
            $RepositoryUrlForm.Activate()
            $RepositoryUrlForm.Topmost = $True
            $TextBox.Focus()
        })

        While ($True) {
            Try {
                Write-Log INFO 'Displaying Repository URL input form.'
                [Windows.Forms.DialogResult]$DialogResult = $RepositoryUrlForm.ShowDialog($Owner)
            }
            Finally {$Owner.ReleaseHandle()}

            If ($DialogResult -eq [Windows.Forms.DialogResult]::OK) {
                [String]$NewUrl = $TextBox.Text
                Write-Log INFO "Repository URL input received: '$NewUrl'. Validating."
                Try   {
                    [PSCustomObject]$RepositoryInfo = Get-RepositoryInfo -RepoUrl $NewUrl -EA 1
                    Break
                }
                Catch {
                    $TextBox.Text = ''
                    Write-Log ERROR "Invalid repository URL: $($_.Exception.Message)."
                    [Void][Windows.MessageBox]::Show("No valid repository found for the provided URL.`nPlease try again.", 'Invalid repository URL', 0, 16)
                }
            }
            ElseIf ($DialogResult -eq [Windows.Forms.DialogResult]::Cancel) {
                Write-Log INFO 'Repository URL input cancelled by user.'
                If ($AllowCancel.IsPresent) {Return $Global:RepositoryUrl, $Global:RepositoryInfo, 'Cancelled by user.'}
                Wait-WriteAndExit 'Cannot continue without a valid repository URL.'
            }
            Else {Continue} # Invalid dialog result
        }

        Return (Save-RepositoryUrl $NewUrl $RepositoryInfo)
    }
    #endregion

    #region Write-HostFancy
    Function Write-HostFancy {
        [CmdletBinding()]
        [OutputType([Void])]

        Param (
            [Parameter(Position = 0)][String[]]$String  = @(''),
            [Parameter(Position = 1)][UInt16]$Speed     = 0,
            [Alias('Fg')][ConsoleColor]$ForegroundColor = [Console]::ForegroundColor,
            [Alias('Bg')][ConsoleColor]$BackgroundColor = [Console]::BackgroundColor,
            [Alias('Nn')][Switch]$NoNewline
        )

        [String[]]$Text   = $String -Join "`n" -Split "`n"
        [Hashtable]$Splat = @{
            ForegroundColor = $ForegroundColor
            BackgroundColor = $BackgroundColor
            NoNewline       = $NoNewline.IsPresent
        }
        Remove-UnknownColors $Splat
        ForEach ($Line in $Text) {
            Write-Host @Splat ($Line + ' ' * [Math]::Max(0, [Console]::BufferWidth - $Line.Length - [Console]::CursorLeft))
            Start-Sleep -Milliseconds ($Speed, 0)[[String]::IsNullOrWhiteSpace($Line)]
        }
    }
    #endregion

    #region Clear-HostFancy
    Function Clear-HostFancy {
        [CmdletBinding()]
        [OutputType([Void])]

        Param (
            [Parameter(Position = 0)][UInt16]$Lines = 10,
            [Parameter(Position = 1)][UInt16]$From  = 0,
            [Parameter(Position = 2)][UInt16]$Speed = 50,
            [Switch]$NoReturn
        )

        [Hashtable]$Splat = @{
            Object          = ' ' * [Console]::BufferWidth
            ForegroundColor = [Console]::ForegroundColor
            BackgroundColor = [Console]::BackgroundColor
        }
        Remove-UnknownColors $Splat
        [Console]::SetCursorPosition(0, $From)
        For ([UInt16]$Y = 0; $Y -lt $Lines - 1; $Y++) {
            Write-Host @Splat
            Start-Sleep -Milliseconds $Speed
        }
        If (!$NoReturn.IsPresent) {[Console]::SetCursorPosition(0, $From)}
    }
    #endregion

    #region Get-PersistentStorage
    Function Get-PersistentStorage {
        [CmdletBinding()]
        [OutputType([Collections.Generic.List[String]])]

        Param (
            [IO.FileInfo]$File = $Global:ScriptPath,
            [String]$Eof       = '#PERSIST_END',
            [String]$Bof
        )

        Write-Log INFO 'Received persistent storage request.'

        [Collections.Generic.List[String]]$Data = @()
        [Text.UTF8Encoding]$Utf8Encoding        = [Text.UTF8Encoding]::New($False)
        [Bool]$InRange                          = !$PSBoundParameters.ContainsKey('Bof')

        If ($PSVersionTable.PSVersion.Major -lt 7) {
            Try {
                [IO.StreamReader]$Reader = [IO.StreamReader]::New($File, $Utf8Encoding)

                Write-Log INFO "Initialized StreamReader synchronous enumerator for '$File'."

                If ($InRange) {Write-Log INFO "Performing synchronous enumeration until EOF token '$Eof'."}
                Else          {Write-Log INFO "Performing synchronous enumeration until EOF token '$Eof'. Ignoring data preceding BOF token '$Bof'."}

                While ($Reader.Peek() -ne -1) {
                    [String]$Line = $Reader.ReadLine()
                    If     ($Line -eq '')   {Continue}
                    ElseIf (!$InRange)      {$InRange = $Line -eq $Bof}
                    ElseIf ($Line -eq $Eof) {Break}
                    Else                    {$Data.Add($Line)}
                }
                Write-Log INFO "Enumeration halted on $($Data.Count): Current='$Line'"
            }
            Catch   {Write-Log ERROR "Failed to read persistent storage: $($_.Exception.Message)"; Throw $_}
            Finally {If ($Null -ne $Reader) {$Reader.Dispose()} Write-Log INFO 'Disposed StreamReader.'}
        }
        Else {
            Try {
                [Threading.CancellationTokenSource]$Cancellation    = [Threading.CancellationTokenSource]::New()
                [Collections.Generic.IAsyncEnumerable[String]]$Enum = [IO.File]::ReadLinesAsync($File, $Utf8Encoding, $Cancellation.Token)
                [Collections.Generic.IAsyncEnumerator[String]]$Feed = $Enum.GetAsyncEnumerator($Cancellation.Token)

                Write-Log INFO "Initialized cancellation token and asynchronous enumerator for '$File'."

                If ($InRange) {Write-Log INFO "Performing asynchronous enumeration until EOF token '$Eof'."}
                Else          {Write-Log INFO "Performing asynchronous enumeration until EOF token '$Eof'. Ignoring data preceding BOF token '$Bof'."}

                While ($Feed.MoveNextAsync().AsTask().Result -And !$Cancellation.IsCancellationRequested) {
                    [String]$Line = $Feed.Current
                    If     ($Line -eq '')   {Continue}
                    ElseIf (!$InRange)      {$InRange = $Line -eq $Bof}
                    ElseIf ($Line -eq $Eof) {$Cancellation.Cancel()}
                    Else                    {$Data.Add($Line)}
                }
                Write-Log INFO "Enumeration halted on $($Data.Count): IsCancellationRequested=$($Cancellation.IsCancellationRequested); Current='$Line'"
            }
            Catch   {Write-Log ERROR "Failed to read persistent storage: $($_.Exception.Message)"; Throw $_}
            Finally {
                If ($Null -ne $Feed)         {[Void]$Feed.DisposeAsync()}
                If ($Null -ne $Cancellation) {$Cancellation.Dispose()}
                Write-Log INFO 'Disposed feed and cancellation token.'
            }
        }
        If ($Data.Count -eq 0) {
            Write-Log ERROR "Failed to read persistent storage: No data was read using EOF '$Eof'$(('', " + BOF '$Bof'")[$PSBoundParameters.ContainsKey('Bof')])."
            Throw 'Failed to read persistent storage: No data was read.'
        }
        Write-Log INFO "Retrieved $($Data.Count) entries:`n$($Data -Join "`n")"
        
        Return $Data
    }
    #endregion

    #region Set-PersistentStorage
    Function Set-PersistentStorage {
        [CmdletBinding()]
        [OutputType([Void])]

        Param (
            [Parameter(Mandatory, Position = 0)][Collections.Generic.List[String]]$Data,
            [Parameter(Position = 1)][IO.FileInfo]$File = $Global:ScriptPath,
            [String]$Eof = '#PERSIST_END',
            [String]$Bof
        )

        Write-Log INFO 'Received persistent storage write request.'

        [Collections.Generic.List[String]]$FileContents = Get-FileContent $File
        Write-Log INFO "Loaded '$File'."

        [Int]$BofIndex = If ($PSBoundParameters.ContainsKey('Bof')) {$FileContents.IndexOf($Bof)} Else {0}
        If ($BofIndex -eq -1) {
            Write-Log WARN "BOF token '$Bof' not detected in '$($File.Name)'. Using start index 0. Inserting token at index 0 of provided data."
            $Data.Insert(0, $Bof)
            $BofIndex = 0
        }

        [Int]$EofIndex = $FileContents.IndexOf($Eof)
        If ($EofIndex -eq -1) {
            $Data.Add($Eof)
            Write-Log WARN "Failed to retrieve existing storage: EOF token '$Eof' not detected in '$($File.Name)'. Appending token to provided storage data."
            Write-Log WARN 'Attempting to retrieve existing storage by line matching. EOF: ''<#'''
            [Int]$EofIndex = $FileContents.IndexOf('<#')
            If ($EofIndex -eq -1) {
                Write-Log ERROR "Failed to retrieve existing storage: EOF token '<#' not detected in '$($File.Name)'. Aborting operation."
                Throw "Failed to retrieve existing storage: EOF token '<#' not detected in '$($File.Name)'."
            }
            Else {
                [Collections.Generic.List[String]]$_Storage = $FileContents.GetRange(0, $EofIndex)
                For ([UInt32]$Index = $_Storage.Count - 1; $Index -ge 0; $Index--) {If ($_Storage[$Index] -NotMatch '^#(NUM|DEC|STR)_[a-z]+=.+;$') {$_Storage.RemoveAt($Index)} Else {Break}}
                If ($_Storage.Count -eq 0) {
                    Write-Log ERROR 'Failed to retrieve existing storage: No valid data detected in storage range. Aborting operation.'
                    Throw 'Failed to retrieve existing storage: No valid data detected in storage range.'
                }
                Write-Log INFO 'Detected storage data by line matching.'
                [Collections.Generic.List[String]]$ExistingStorage = $_Storage
            }
        }
        Else {[Collections.Generic.List[String]]$ExistingStorage = $FileContents.GetRange($BofIndex, $EofIndex)}

        Write-Log INFO "Existing storage: $BofIndex..$($ExistingStorage.Count)/$($FileContents.Count) entries."

        If ((Get-StringHash $ExistingStorage) -eq (Get-StringHash $Data)) {
            Write-Log INFO 'No changes detected in provided persistent storage. Aborting operation.'
            Return
        }

        $FileContents.RemoveRange($BofIndex, $ExistingStorage.Count)
        $FileContents.InsertRange($BofIndex, $Data)
        
        Write-Log INFO "Removed old storage range $BofIndex..$($ExistingStorage.Count). Inserted new storage range: $BofIndex..$($Data.Count)"

        Set-Utf8Content $File $FileContents -NoNewline

        Write-Log INFO 'Successfully updated persistent storage data.'
    }
    #endregion

    #region Read-EmbeddedValue
    Function Read-EmbeddedValue {
        [CmdletBinding()]
        [OutputType([Object])]

        Param (
            [Parameter(Mandatory, Position = 0)][UInt32]$Index,
            [Parameter(Position = 1)][Collections.Generic.List[String]]$CustomData
        )
        
        Write-Log INFO 'Received embedded value read request.'

        If ($Index -eq 0) {
            [Reflection.TypeInfo]$Type     = [String]
            [Reflection.TypeInfo]$BaseType = [String]
        }
        Else {
            ForEach ($Entry in $Global:DataIndices.GetEnumerator()) {
                If ($Entry.Value.Index -eq $Index) {
                    [Reflection.TypeInfo]$Type     = $Global:DataIndices[$Entry.Name].Type
                    [Reflection.TypeInfo]$BaseType = $Global:DataIndices[$Entry.Name].BaseType
                    Break
                }
                Continue
            }
        }

        If ($PSBoundParameters.ContainsKey('CustomData')) {
            [Collections.Generic.List[String]]$ScriptData = $CustomData
            Write-Log INFO 'Reading embedded value from provided custom data.'
        }
        Else {[Collections.Generic.List[String]]$ScriptData = $Global:StoredData}

        [String]$Info,   [String]$RawValue = $ScriptData[$Index].Substring(0, $ScriptData[$Index].IndexOf(';')).Substring(1) -Split '=', 2
        [String]$Format, [String]$Name     = $Info -Split '_', 2

        $Value = $RawValue

        Write-Log INFO "Read embedded value on index $Index of type '$($BaseType.Name)' to key '$Name' as '$Value' of type '$($Type.Name)'."
        Return ($Value -As $Type)
    }
    #endregion

    #region Read-AllEmbeddedValues
    Function Read-AllEmbeddedValues {
        [CmdletBinding()]
        [OutputType([Hashtable])]

        Param (
            [Hashtable]$DataIndices = $Global:DataIndices,
            [Collections.Generic.List[String]]$CustomData,
            [Switch]$IncludeVersionIndex
        )
        
        Write-Log INFO 'Received read request of all embedded values.'
        If ($PSBoundParameters.ContainsKey('CustomData')) {
            [Collections.Generic.List[String]]$ScriptData = $CustomData
            Write-Log INFO 'Reading embedded values from provided custom data.'
        }
        Else {[Collections.Generic.List[String]]$ScriptData = $Global:StoredData}
        
        If ($IncludeVersionIndex.IsPresent) {$DataIndices['ScriptVersion'] = [Hashtable]@{Index = 0; BaseType = [String]; Type = [String]}}
        [Hashtable]$ReadData          = @{}
        [String[]]$Pairs              = @()

        ForEach ($Key in $DataIndices.Keys) {
            [String]$ScriptLine              = $ScriptData[$DataIndices.$Key.Index]
            [String]$Info, [String]$RawValue = $ScriptLine -Split '=', 2

            $Info     = $Info.Substring(1)
            $RawValue = $RawValue.Substring(0, $RawValue.Length - 1)

            [String]$Format, [String]$Name = $Info -Split '_', 2

            $Value = $RawValue -As $DataIndices.$Key.BaseType

            $Pairs         += "$($Key.PadRight(16))> '$($Value -As $DataIndices.$Key.Type)'"
            $ReadData[$Key] = ($Value -As $DataIndices.$Key.Type)
        }
        Write-Log INFO "All embedded values read ($($ReadData.Keys.Count)):`n$($Pairs -Join "`n")"
        Return $ReadData
    }
    #endregion

    #region New-EmbeddedValue
    Function New-EmbeddedValue {
        [CmdletBinding()]
        [OutputType([String])]

        Param (
            [Parameter(Mandatory, Position = 0)][String]$SourceData,
            [Parameter(Mandatory, Position = 1)][AllowNull()]$Value,
            [Parameter(Position = 2)][Reflection.TypeInfo]$Type,
            [Parameter(Position = 3)][Reflection.TypeInfo]$BaseType = [String]
        )
        
        Write-Log INFO "Received new embedded value request of '$Value'."

        [String]$DataKey = $SourceData.Substring(0, $SourceData.IndexOf('='))

        Write-Log INFO "Created new embedded key/value pair $("'$DataKey'".PadRight(19))= '$($Value -As $BaseType)'"

        Return "$DataKey=$($Value -As $BaseType);"
    }
    #endregion

    #region Write-EmbeddedValue
    Function Write-EmbeddedValue {
        [CmdletBinding()]
        [OutputType([Void])]

        Param (
            [Parameter(Mandatory, Position = 0)][UInt32]$Index,
            [Parameter(Mandatory, Position = 1)]
            [AllowEmptyString()]
            [String]$Value
        )

        Write-Log INFO "Received embedded value write request: '$Value' at index $Index."

        ForEach ($Entry in $Global:DataIndices.GetEnumerator()) {
            If ($Entry.Value.Index -eq $Index) {
                [Reflection.TypeInfo]$Type     = $Entry.Value.Type
                [Reflection.TypeInfo]$BaseType = $Entry.Value.BaseType
                Break
            }
            Continue
        }

        [Collections.Generic.List[String]]$ScriptData = Get-PersistentStorage
        $ScriptData[$Index] = New-EmbeddedValue $ScriptData[$Index] $Value $Type $BaseType
        
        Set-PersistentStorage $ScriptData
        Write-Log INFO "Embedded value '$Value' written to index $Index as type '$($BaseType.Name)'."
    }
    #endregion

    #region Write-AllEmbeddedValues
    Function Write-AllEmbeddedValues {
        [CmdletBinding()]
        [OutputType([Void])]

        Param ()
        
        Write-Log INFO 'Received write request for all embedded values.'

        [Collections.Generic.List[String]]$ScriptData = Get-PersistentStorage
        [String[]]$Pairs = @()

        ForEach ($Key in $Global:DataIndices.Keys) {
            [String]$Value = Get-Variable "$Key" -ValueOnly -Scope Global
            [UInt32]$Index = $Global:DataIndices.$Key.Index
            [Reflection.TypeInfo]$Type     = $Global:DataIndices.$Key.Type
            [Reflection.TypeInfo]$BaseType = $Global:DataIndices.$Key.BaseType

            $Pairs += "'$Key' > '$($Value -As $BaseType)'"

            $ScriptData[$Index] = New-EmbeddedValue $ScriptData[$Index] $Value $Type $BaseType
        }
        Set-PersistentStorage $ScriptData
        Write-Log INFO "All embedded values written ($($Pairs.Count)):`n$($Pairs -Join "`n")"
    }
    #endregion

    #region Set-DrawFrequency
    Function Set-DrawFrequency {
        [CmdletBinding()]
        [OutputType([UInt16])]

        Param ()

        Write-Log INFO 'Received draw frequency set request.'

        While ($True) {
            [UInt16]$NewDrawFrequency = $Null
            [Console]::Clear()
            Write-HostFancy ($Global:ScriptDetails.ShortTitle + ' - Set Draw Frequency')
            Write-Ansi (@(
                'Select the frequency at which the console UI updates during operations:',
                '',
                '  [1] Slower (2000 ms)',
                '  [2] Slow (1000 ms)',
                '  [3] Normal (500 ms)',
                '  [4] Fast (250 ms)',
                '  [5] Faster (100 ms)',
                '  [6] Fastest (0 ms)',
                '',
                'Use keys [1] through [6] to select an option, or [ESC] to cancel.'
            ) -Join "`n")

            $NewDrawFrequency = Switch (Read-KeyPress) {
                49 {Write-Log INFO 'New draw frequency selected: Slower (2000 ms).'; 2000; Break} # [1]
                50 {Write-Log INFO 'New draw frequency selected: Slow   (1000 ms).'; 1000; Break} # [2]
                51 {Write-Log INFO 'New draw frequency selected: Normal  (500 ms).'; 500;  Break} # [3]
                52 {Write-Log INFO 'New draw frequency selected: Fast    (250 ms).'; 250;  Break} # [4]
                53 {Write-Log INFO 'New draw frequency selected: Faster  (100 ms).'; 100;  Break} # [5]
                54 {Write-Log INFO 'New draw frequency selected: Fastest   (0 ms).'; 0;    Break} # [6]
                Default {Invoke-Beep; Continue} # Invalid
            }
            If ($Null -ne $NewDrawFrequency) {Break}
        }
        Write-EmbeddedValue $Global:DataIndices.DrawFrequency.Index $NewDrawFrequency
        Write-Log INFO "Draw frequency updated to $NewDrawFrequency ms"
    }
    #endregion

    #region Switch-GrammaticalNumber
    Function Switch-GrammaticalNumber {
        [CmdletBinding(DefaultParameterSetName = 'Auto')]
        [OutputType([String], [String[]])]

        Param (
            [Parameter(Mandatory, Position = 0, ValueFromPipeline)][String]$Word,
            [Parameter(Position = 1, ParameterSetName = 'Count')][Int64[]]$Count,
            [Parameter(ParameterSetName = 'Singular')][Alias('S')][Switch]$Singularize,
            [Parameter(ParameterSetName = 'Plural')][Alias('P')][Switch]$Pluralize
        )

        Write-Log INFO "Received grammatical number switch request for '$Word', $($PSCmdlet.ParameterSetName)."

        If (!$Global:PluralizerService) {
            Write-Log ERROR 'Pluralization service is unavailable.'
            Throw 'Pluralization service is unavailable'
        }

        [String]$ParamSet = $PSCmdlet.ParameterSetName
        [String]$Plural   = $Global:PluralizerService.Pluralize($Word)
        [String]$Singular = $Global:PluralizerService.Singularize($Word)

        If ($ParamSet -eq 'Count' -And $Count.Count -gt 1) {[String[]]$Return = ForEach ($Instance in $Count) {($Plural, $Singular)[[Math]::Abs($Instance) -eq 1]}}
        Else {[String]$Return = Switch ($ParamSet) {
            'Auto'     {($Plural, $Singular)[$Global:PluralizerService.IsSingular($Word)]; Break}
            'Count'    {($Plural, $Singular)[[Math]::Abs($Count[0]) -eq 1]; Break}
            'Singular' {$Singular; Break}
            'Plural'   {$Plural; Break}
            Default    {$Word; Break}
        }}

        If ($Word -ne $Return) {Write-Log INFO "Grammatical number switched: '$Word' > '$Return'"}
        Else                   {Write-Log INFO "No switch needed for '$Word'."}

        Return $Return
    }
    #endregion

    #region Get-EnglishCulture
    Function Get-EnglishCulture {
        [CmdletBinding()]
        [OutputType([CultureInfo])]

        Param ([Switch]$Set)

        Write-Log INFO 'Received optimal English culture request.'
        # Default: 1033, en-US (English, United States)

        [CultureInfo]$CurrentCulture = [CultureInfo]::CurrentCulture
        Write-Log INFO "Current culture: LCID $($CurrentCulture.LCID) - $($CurrentCulture.Name) ($($CurrentCulture.DisplayName))"

        [String[]]$EngCultures = ([CultureInfo]::GetCultures([Globalization.CultureTypes]::AllCultures) | Where-Object {$_.Name -Like 'en-*'}).Name | Select-Object -Unique
        Write-Log INFO "Collected $($EngCultures.Count) EN culture candidates."

        # Minimal Linux installs may run .NET in invariant-globalization mode, where 'en-*' cultures do not exist
        Try   {[CultureInfo]$OptimalCulture = [CultureInfo]::GetCultureInfo(('en-US', $CurrentCulture.Name)[$CurrentCulture.Name -In $EngCultures])}
        Catch {
            Write-Log WARN "English culture unavailable ($($_.Exception.Message)). Using the invariant culture."
            [CultureInfo]$OptimalCulture = [CultureInfo]::InvariantCulture
        }
        Write-Log INFO "Optimal EN culture: LCID $($OptimalCulture.LCID) - $($OptimalCulture.Name) ($($OptimalCulture.DisplayName))"

        If ($Set.IsPresent -And $CurrentCulture -ne $OptimalCulture) {
            [CultureInfo]::CurrentCulture = $OptimalCulture
            $CurrentCulture = [CultureInfo]::CurrentCulture
            Write-Log INFO "Set Session culture: LCID $($OptimalCulture.LCID) - $($OptimalCulture.Name) ($($OptimalCulture.DisplayName))"
        }
        Return $OptimalCulture
    }
    #endregion

    #region Get-LoadOrderData
    Function Get-LoadOrderData {
        [CmdletBinding()]
        [OutputType([Hashtable], [String], [Object[]])]

        Param (
            [String]$Name = $Global:LoadOrder,
            [Switch]$Data,
            [Switch]$Raw
        )

        Write-Log INFO "Received load order data request for '$Name'."

        If     ([IO.Path]::GetExtension($Name) -eq '.order') {Write-Log INFO "Load order data source: $Name (LOCAL)";    [String]$Content = Get-FileContent $Name -Raw} 
        ElseIf (!$Global:OfflineMode)                        {Write-Log INFO "Load order data source: $Name.cfg (REPO)"; [String]$Content = Get-FileContent -FromBytes (Get-ModRepoFile "$Name.cfg" -UseIwr).Content -Raw}
        Else                                                 {Write-Log ERROR "Load order data unavailable: Unable to reach data source for $Name.cfg (REPO)."; Throw [ApplicationException]::New('Unavailable. (Offline mode)')}

        If (!(Test-LoadOrderFormat $Content -ShowInfo -ContinueOnError)) {Throw 'Invalid load order data'}
        [Hashtable]$LoadOrderData = Get-ModData $Content

        Write-Log INFO "Successfully imported load order data from '$Name'"

        If     ($Data.IsPresent -And $Raw.IsPresent)  {Return $LoadOrderData, $Content}
        ElseIf ($Data.IsPresent -And !$Raw.IsPresent) {Return $LoadOrderData}
        ElseIf (!$Data.IsPresent -And $Raw.IsPresent) {Return $Content}
        Else                                          {Return}
    }
    #endregion

    #region Remove-InactiveMods
    Function Remove-InactiveMods {
        [CmdletBinding()]
        [OutputType([Void])]

        Param ()

        Write-Log INFO 'Received inactive mod removal request.'

        [UInt16]$DeletedTargets = 0
        [UInt64]$OldSize        = 0

        [IO.FileInfo[]]$EnabledFiles = ForEach ($Key in $Global:LoadOrderData.Keys | Where-Object {$Global:LoadOrderData[$_].Type -ne 'Workshop'}) {[IO.Path]::GetFileName($Global:LoadOrderData[$Key].SourcePath)}
        [IO.FileInfo[]]$Targets      = ForEach ($File in Get-ChildItem *.scs -File) {$OldSize += $File.Length; If ($File -NotIn $EnabledFiles -And (($File.Name -In $Global:OnlineData.PSObject.Properties.Name -And [Int]$Global:DdSel -eq 1) -Or [Int]$Global:DdSel -eq 2)) {$File}}

        If (!$Targets) {
            Write-Log INFO 'No mods to delete.'
            Write-Host ("$($UiBox.DoubleV) No mods to delete.".PadRight($Global:UIRowLine - 1) + $UiBox.DoubleV)
            Return
        }
        Else {Write-Log INFO "Detected $($Targets.Count) inactive $(Switch-GrammaticalNumber 'mod' $Targets.Count) for deletion."}

        [Byte]$TargetPadding = ($Targets.Name | Sort-Object Length)[-1].Length + 8

        Write-Host ("$($UiBox.DoubleV) Deleting $($Targets.Count) inactive $(Switch-GrammaticalNumber 'mod' $Targets.Count):".PadRight($Global:UIRowLine - 1) + $UiBox.DoubleV)

        ForEach ($Target in $Targets) {
            Write-Host -NoNewline (("$($UiBox.DoubleV)   " + "'$($Target.Name)'...".PadRight($TargetPadding)).PadRight($Global:UIRowLine - 1) + $UiBox.DoubleV)
            
            Try {
                $Target.Delete()
                $DeletedTargets++

                Write-Log INFO "Deleted inactive mod '$Target'"
                [Console]::SetCursorPosition($TargetPadding, [Console]::CursorTop)
                Write-Host -NoNewline -ForegroundColor Green 'Deleted'
            }
            Catch {
                Write-Log WARN "Failed to delete mod '$Target': $($_.Exception.Message)"
                Write-Host -NoNewline -ForegroundColor Red "Failed to delete. See $($Global:SessionLog.Name).".PadRight($Global:UIRowLine - $TargetPadding - 3)
                Write-Host $UiBox.DoubleV
            }
        }
        [String]$DeletionResult = Switch ($OldSize - (Get-ItemPropertyValue *.scs Length | Measure-Object -Sum).Sum) {
            {[Math]::Abs($_) -lt 1024}   {"$_ B"; Break}
            {[Math]::Abs($_) -lt 1024kB} {"$([Math]::Round($_ / 1kB, 1)) kB"; Break}
            {[Math]::Abs($_) -lt 1024MB} {"$([Math]::Round($_ / 1MB, 1)) MB"; Break}
            {[Math]::Abs($_) -ge 1024MB} {"$([Math]::Round($_ / 1GB, 2)) GB"; Break}
        }
        $DeletionResult = "Deleted $DeletedTargets inactive $(Switch-GrammaticalNumber 'mod' $DeletedTargets) ($DeletionResult)"
        Write-Log INFO $DeletionResult
        Write-Host -NoNewline ($UiBox.DoubleV.PadRight($Global:UIRowLine - 1) + "$($UiBox.DoubleV)`n" + "$($UiBox.DoubleV) ")
        Write-Host -NoNewline -ForegroundColor Green $DeletionResult.PadRight($Global:UIRowLine - 2)
        Write-Host $UiBox.DoubleV
    }
    #endregion

    #region Select-LoadOrder
    Function Select-LoadOrder {
        [CmdletBinding()]
        [OutputType([String])]

        Param ()

        Write-Log INFO 'Received load order selection request.'

        If (!$Global:AllLoadOrders -Or $Global:AllLoadOrders.Count -le 1) {
            Write-Log WARN 'No load orders detected. Aborting selection and using the current load order.'
            Return $Global:LoadOrder
        }

        Write-Log INFO 'Displaying load order selection prompt.'

        Clear-Host
        Write-Host ' SELECT MOD LOAD ORDER'
        Write-Host ($Global:UiLine * [Console]::BufferWidth)

        [Byte]$Selected                                   = (0, $Global:AllLoadOrders.IndexOf($Global:LoadOrder))[$Global:LoadOrder -In $Global:AllLoadOrders]
        [String]$PreviousLoadOrder                        = $Global:LoadOrder
        [Management.Automation.Host.Coordinates]$StartPos = $Host.UI.RawUI.CursorPosition

        Do {
            $Host.UI.RawUI.CursorPosition = $StartPos
            [Byte]$Iteration              = 0

            ForEach ($Order in $Global:AllLoadOrders) {
                [Bool]$IsSelected = $Iteration -eq $Selected

                Write-Host -NoNewline ' '
                Write-HostX 0 -Color ('DarkGray', 'Green')[$IsSelected] (' ' + ('   ', '>> ')[$IsSelected] + "$Order ") -Newline

                $Iteration++
            }
            
            Write-Ansi "`n * Use the <cyan>[UP]</cyan> and <cyan>[DOWN]</cyan> keys to select a load order.`n * Press <cyan>[ENTER]</cyan> to confirm your selection, or <cyan>[ESC]</cyan> to cancel.`n"

            [String]$SelectedLoadOrder = $Global:AllLoadOrders[$Selected]
            Write-Log INFO "Selection set: '$SelectedLoadOrder'"

            Do {
                [Bool]$UpdateSelection = $False
                Switch (Read-KeyPress) {
                    13 { # [ENTER]
                        [String]$ConfirmedSelection = ($PreviousLoadOrder, $SelectedLoadOrder)[$SelectedLoadOrder -ne $PreviousLoadOrder]
                        Write-Log INFO "Selection confirmed: '$ConfirmedSelection'"
                        Clear-Host
                        Return $ConfirmedSelection
                    }
                    27 { # [ESC]
                        Write-Log INFO "Selection cancelled. Reverting to previous value: '$PreviousLoadOrder'"
                        Clear-Host
                        Return $PreviousLoadOrder
                    }
                    38 { # [UP]
                        If ($Selected -gt 0) {$Selected--} Else {Invoke-Beep}
                        $UpdateSelection = $True
                        Break
                    }
                    40 { # [DOWN]
                        If ($Selected -lt $Global:AllLoadOrders.Count - 1) {$Selected++} Else {Invoke-Beep}
                        $UpdateSelection = $True
                        Break
                    }
                    Default {Continue}
                }
            } Until ($UpdateSelection)
        } While ($True)
    }
    #endregion

    #region Set-ActiveLoadOrder
    Function Set-ActiveLoadOrder {
        [CmdletBinding()]
        [OutputType([String])]

        Param ([Parameter(Mandatory)][String]$LoadOrder)

        If ($LoadOrder -ne $Global:LoadOrder) {
            Write-EmbeddedValue $Global:DataIndices.LoadOrder.Index $LoadOrder
            Write-Log INFO "Active load order changed from '$Global:LoadOrder' to '$LoadOrder'"

            Return $LoadOrder
        }
        Return $Global:LoadOrder
    }
    #endregion

    #region Get-LoadOrderList
    Function Get-LoadOrderList {
        [CmdletBinding()]
        [OutputType([String[]])]

        Param ()

        If ($Global:OfflineMode) {
            Write-Log WARN 'Can''t fetch load orders in offline mode'
            Return [String[]]@($Global:LoadOrder)
        }
        [String[]]$LoadOrderList = (Get-ModRepoFile $Global:RepositoryInfo.$Global:GameNameShort.Orders -UseIwr).Content | ConvertFrom-Json
        Write-Log INFO "Fetched available load orders ($($LoadOrderList.Count)) from master server"

        Return $LoadOrderList
    }
    #endregion

    #region Test-LoadOrderFormat
    Function Test-LoadOrderFormat {
        [CmdletBinding()]
        [OutputType([Bool], [String[]])]

        Param (
            [Parameter(Position = 0)][String]$Content,
            [Switch]$ShowInfo,
            [Switch]$ContinueOnError,
            [Switch]$ReturnInfo
        )

        Write-Log INFO 'Received load order format validation request.'

        [Regex]$HeaderValidationExpr = '(?-i)^ ?active_mods: ?\d+$(?i)'
        [Regex]$FormatValidationExpr = '(?-i)^ ?active_mods\[\d+\]: ?"(?:mod_workshop_package\.00000000[0-9A-F]{8}|[\w\- ]+)\|.+"$'
        [Regex]$TotalValueExpr       = '(?<=(?-i)^ ?active_mods(?i): ?)\d+(?=$)'
        [Regex]$IndexValueExpr       = '(?<=(?-i)^ ?active_mods(?i)\[)\d+(?=\]:)'

        [Hashtable]$WhxSplat = @{
            X       = 0
            Color   = [ConsoleColor]::Red
            Newline = $True
        }
        [Byte]$IndexModifier = 2
        [Bool]$IsValid       = $True
        [String[]]$Failures  = @()

        Try {
            [String]$Header, [String]$RawData = $Content -Split "`n", 2
            [String[]]$Data                   = $RawData -Split "`n"

            # Check header
            If ($Header -NotMatch $HeaderValidationExpr) {
                [String]$FailureMessage = "$Name : Invalid header format '$Header'"
                $Failures              += $FailureMessage

                Write-Log ERROR $FailureMessage

                If ($ShowInfo.IsPresent)        {Write-HostX @WhxSplat $FailureMessage}
                If ($ContinueOnError.IsPresent) {$IsValid = $False} Else {Throw [ApplicationException]::New($FailureMessage)}
            }
            # Match expected entries with actual entries
            [UInt16]$ExpectedCount = Switch ([Regex]::Match($Header, $TotalValueExpr).Value) {
                {[UInt16]::TryParse($_, [Ref]$Null)} {[UInt16]::Parse($_); Break}
                Default {
                    [String]$FailureMessage = "$Name : Can't parse header mod count '$_' from '$Header'"
                    $Failures              += $FailureMessage

                    Write-Log ERROR $FailureMessage
                    If ($ShowInfo.IsPresent)        {Write-HostX @WhxSplat $FailureMessage}
                    If ($ContinueOnError.IsPresent) {$IsValid = $False} Else {Throw [ApplicationException]::New($FailureMessage)}
                }
            }
            If ($Data.Count -ne $ExpectedCount) {
                [String]$FailureMessage = "$Name : Invalid mod count. Expected '$ExpectedCount', got '$($Data.Count)'"
                $Failures              += $FailureMessage

                Write-Log ERROR $FailureMessage
                If ($ShowInfo.IsPresent)        {Write-HostX @WhxSplat $FailureMessage}
                If ($ContinueOnError.IsPresent) {$IsValid = $False} Else {Throw [ApplicationException]::New($FailureMessage)}
            }

            # Check formatting and indices
            For ([UInt16]$Index = 0; $Index -lt $Data.Count; $Index++) {

                [UInt16]$Line       = $Index + $IndexModifier
                [String]$Entry      = $Data[$Index]
                [UInt16]$EntryIndex = Switch ([Regex]::Match($Entry, $IndexValueExpr).Value) {
                    {[UInt16]::TryParse($_, [Ref]$Null)} {[UInt16]::Parse($_); Break}
                    Default {
                        [String]$FailureMessage = "$Name ($Line): Can't parse entry index '$_' from '$Entry'"
                        $Failures              += $FailureMessage

                        Write-Log ERROR $FailureMessage
                        If ($ShowInfo.IsPresent)        {Write-HostX @WhxSplat $FailureMessage}
                        If ($ContinueOnError.IsPresent) {$IsValid = $False} Else {Throw [ApplicationException]::New($FailureMessage)}
                    }
                }

                If ($EntryIndex -ne $Index) {
                    [String]$FailureMessage = "$Name ($Line): Expected index $Index but received $EntryIndex"
                    $Failures              += $FailureMessage

                    Write-Log ERROR $FailureMessage
                    If ($ShowInfo.IsPresent)        {Write-HostX @WhxSplat $FailureMessage}
                    If ($ContinueOnError.IsPresent) {$IsValid = $False} Else {Throw [ApplicationException]::New($FailureMessage)}
                }

                If ($Entry -NotMatch $FormatValidationExpr) {
                    [String]$FailureMessage = "$Name ($Line): Malformed entry '$Entry'"
                    $Failures              += $FailureMessage

                    Write-Log ERROR $FailureMessage
                    If ($ShowInfo.IsPresent)        {Write-HostX @WhxSplat $FailureMessage}
                    If ($ContinueOnError.IsPresent) {$IsValid = $False} Else {Throw [ApplicationException]::New($FailureMessage)}
                }
            }
        }
        Catch {
            If ($_.Exception -IsNot [ApplicationException]) {
                [String]$FailureMessage = "$Name : " + $_.Exception.Message
                $Failures              += $FailureMessage

                Write-Log ERROR $FailureMessage
                If ($ShowInfo.IsPresent) {Write-HostX @WhxSplat $FailureMessage}
            }
            Return ($False, $Failures)[$ReturnInfo.IsPresent]
        }
        If (!$IsValid) {Write-Log ERROR "$Name : INVALID - Failed to validate load order format"}
        Else           {Write-Log INFO "$Name : SUCCESS - Successfully validated load order format"}

        Return ($IsValid, $Failures)[$ReturnInfo.IsPresent]
    }
    #endregion

    #region Get-FilePathByDialog
    Function Get-FilePathByDialog {
        [CmdletBinding(DefaultParameterSetName = 'Open')]
        [OutputType([IO.FileInfo], [Void])]

        Param (
            [Parameter(Position = 0)][String]$Title     = 'Select file',
            [Parameter(Position = 1)][String]$Filter    = 'All files (*.*)|*.*',
            [Parameter(Position = 2)][String]$File      = '',
            [Parameter(Position = 3)][String]$Directory = $Global:GameRootDirectory,
            [Parameter(Mandatory, ParameterSetName = 'Open')][Switch]$Open,
            [Parameter(Mandatory, ParameterSetName = 'Save')][Switch]$Save,
            [Parameter(ParameterSetName = 'Open')][Switch]$MultiSelect,
            [Parameter(ParameterSetName = 'Save')][Switch]$NoOverwritePrompt,
            [Parameter(ParameterSetName = 'Save')][Switch]$CreatePrompt,
            [Parameter(ParameterSetName = 'Save')][Switch]$NoPathCheck
        )

        Write-Log INFO 'Received file dialog request.'

        If (!$IsWindows) {
            # Terminal replacement for the Windows Forms file dialogs
            [Bool]$IsSave      = $Save.IsPresent
            [String]$ErrorText = ''

            Clear-Host
            Write-Host $Title
            Write-Host ($Global:UiLine * [Console]::BufferWidth)
            Write-Host "Directory: $Directory"
            Write-Host "File type: $(($Filter -Split '\|')[0])"
            Write-Host "Enter a file path. Relative paths are resolved from the directory above; '~' is your home directory."
            If ($IsSave) {Write-Host "Leave empty to use '$File', or type 'cancel' to abort."}
            Else         {Write-Host 'Leave empty to cancel.'}
            Write-Host

            While ($True) {
                If ($ErrorText) {Write-Host -ForegroundColor Red $ErrorText}

                [String]$Entry = (Read-HostX 'Path').Trim().Trim('"').Trim("'")

                If ($IsSave -And $Entry -eq 'cancel') {Break}
                If ($Entry -eq '')                    {$Entry = $File}
                If ($Entry -eq '')                    {If ($IsSave) {$ErrorText = 'A file name is required.'; Continue} Else {Break}}
                If ($Entry -Match '^~(/|$)')          {$Entry = $HOME + $Entry.Substring(1)}

                [String]$Resolved = [IO.Path]::GetFullPath($Entry, $Directory)

                If (!$IsSave) {
                    If (![IO.File]::Exists($Resolved)) {$ErrorText = "File not found: $Resolved"; Continue}
                }
                Else {
                    If (!$NoPathCheck.IsPresent -And ![IO.Directory]::Exists([IO.Path]::GetDirectoryName($Resolved))) {$ErrorText = "Directory not found: $([IO.Path]::GetDirectoryName($Resolved))"; Continue}

                    If (!$NoOverwritePrompt.IsPresent -And [IO.File]::Exists($Resolved)) {
                        Do {[Byte]$Answer = Read-KeyPress "'$Resolved' already exists. Overwrite? [Y/N]" -Clear} Until ($Answer -In [Byte[]][Char[]]'YN')
                        If ($Answer -ne [Byte][Char]'Y') {$ErrorText = ''; Continue}
                    }
                }
                Write-Log INFO "$($PSCmdlet.ParameterSetName) file prompt result: '$Resolved'"
                Clear-Host
                Return [IO.FileInfo]$Resolved
            }
            Write-Log INFO "$($PSCmdlet.ParameterSetName) file prompt cancelled."
            Clear-Host
            Return
        }

        If ($Save.IsPresent) {[Windows.Forms.SaveFileDialog]$Browser = @{
            CheckPathExists  = !$NoPathCheck.IsPresent
            CreatePrompt     = $CreatePrompt.IsPresent
            OverwritePrompt  = !$NoOverwritePrompt.IsPresent
            FileName         = $File
            InitialDirectory = $Directory
            Filter           = $Filter
            Title            = $Title
        }}
        Else {[Windows.Forms.OpenFileDialog]$Browser = @{
            FileName         = $File
            InitialDirectory = $Directory
            Filter           = $Filter
            Multiselect      = $MultiSelect.IsPresent
            Title            = $Title
        }}
        Write-Log INFO "Initialized $($PSCmdlet.ParameterSetName)FileDialog '$Title'"

        Write-Log INFO "Displaying $($PSCmdlet.ParameterSetName)FileDialog '$Title'"
        [String]$DialogInteraction = $Browser.ShowDialog()

        Write-Log INFO "$($PSCmdlet.ParameterSetName)FileDialog interaction: '$DialogInteraction', FileName: '$($Browser.FileName)'"
        If ($DialogInteraction -eq 'OK') {Return [IO.FileInfo]$Browser.FileName}
    }
    #endregion

    #region Get-RepositoryInfo
    Function Get-RepositoryInfo {
        [CmdletBinding()]
        [OutputType([PSCustomObject])]

        Param (
            [String]$RepoUrl = $Global:RepositoryUrl,
            [String]$Game    = $Global:GameNameShort
        )

        Try   {[PSCustomObject]$RepoData = (Get-ModRepoFile information.json -Repository $RepoUrl -UseIwr).Content | ConvertFrom-Json}
        Catch {
            Write-Log WARN "Failed to retrieve repository information:`n$($_.Exception.Message)"
            Throw "Unable to communicate with master server '$RepoUrl':`n    '$($_.Exception.Message)"
        }
        [UInt16]$Longest      = ($RepoData.PSObject.Properties.Name | Sort-Object Length)[-1].Length
        [String[]]$RepoLogMsg = ForEach ($Name in $RepoData.PSObject.Properties.Name) {$Name + (' ' * ($Longest - $Name.Length)) + ' = ' + $RepoData.$Name}

        Write-Log INFO "Retrieved repository information from '$RepoUrl':`n$($RepoLogMsg -Join "`n")"
        Return $RepoData
    }
    #endregion

    #region Remove-ExpiredLogs
    Function Remove-ExpiredLogs {
        [CmdletBinding()]
        [OutputType([UInt16])]

        Param ([SByte]$Days = $Global:LogRetentionDays)

        Write-Log INFO 'Received log deletion request.'

        $Days = Limit-Range $Days -1 ([SByte]::MaxValue)
        If ($Days -eq -1) {Write-Log INFO 'Log deletion is disabled'; Return 0}

        [DateTime]$Threshold      = [DateTime]::Now.AddDays($Days * -1)
        [IO.FileInfo[]]$TextFiles = Get-ChildItem "$Global:GameModDirectory/*.txt" -File
        [IO.FileInfo[]]$LogFiles  = ForEach ($File in $TextFiles) {
            If ([Regex]::IsMatch($File.Name, "^$Global:SessionId\.log\.txt$")) {Continue}
            If ([Regex]::IsMatch($File.Name, '^[A-F0-9]{8}\.log\.txt$'))       {If ($Days -eq 0 -Or $File.LastWriteTime -lt $Threshold) {$File}}
        }

        If ($LogFiles.Count -eq 0) {Write-Log INFO 'No old logs to delete'; Return 0}
        Else                       {Write-Log INFO "Detected $($LogFiles.Count) expired $(Switch-GrammaticalNumber 'log' $LogFiles.Count) for deletion"}

        [UInt16]$DeletionCount = 0

        ForEach ($Log in $LogFiles) {
            Try {
                [Double]$DaysPastRetention = [Math]::Round(($Threshold - $Log.LastWriteTime).TotalDays, 3)
                $Log.Delete()
                $DeletionCount++
                Write-Log INFO "Deleted log '$($Log.Name)' (Expired by $DaysPastRetention days)"
            }
            Catch {Write-Log WARN "Failed to delete log '$($Log.Name)' (Expired by $DaysPastRetention days): $($_.Exception.Message)"}
        }

        If ($DeletionCount -lt $LogFiles.Count) {Write-Log WARN "Failed to delete $($LogFiles.Count - $DeletionCount) log(s)"}

        Return $DeletionCount
    }
    #endregion

    #region Set-LogRetentionTime
    Function Set-LogRetentionTime {
        # WIP
        [CmdletBinding()]
        [OutputType([SByte])]

        Param ([SByte]$Days)

        # TODO: Remove when finished
        Return $Global:LogRetentionDays

        Write-Log INFO 'Received log retention time update request.'

        $Days = Limit-Range $Days -1 ([SByte]::MaxValue)
        If ($Days -eq $Global:LogRetentionDays) {
            Write-Log INFO "Log retention time is already set to $Days days"
            Return $Global:LogRetentionDays
        }

        Write-EmbeddedValue $Global:DataIndices.LogRetentionDays.Index $Days
        Write-Log INFO "Log retention time updated from $Global:LogRetentionDays to $Days days"

        Return $Days
    }
    #endregion

    #region Compress-Base64Item
    Function Compress-Base64Item {
        [CmdletBinding(DefaultParameterSetName = 'File')]
        [OutputType([String])]

        Param (
            [Parameter(Mandatory, Position = 0, ParameterSetName = 'File')]
            [Alias('$File', 'Path')]
            [IO.FileInfo]$FilePath,

            [Parameter(Mandatory, ParameterSetName = 'Base64')]
            [Alias('B64')]
            [String]$Base64,

            [Parameter(Mandatory, ParameterSetName = 'String')]
            [String]$String,

            [Parameter(ParameterSetName = 'String')]
            [Text.Encoding]$Encoding = [Text.UTF8Encoding]::New($False),

            [ValidateSet('Brotli', 'GZip', 'ZLib', 'Deflate')]
            [String]$Algorithm = 'Brotli',

            [ValidateSet('Optimal', 'Fastest', 'NoCompression', 'SmallestSize', 0, 1, 2, 3)]
            [IO.Compression.CompressionLevel]$CompressionLevel = [IO.Compression.CompressionLevel]::SmallestSize,

            [ValidateRange(-1, 11)]
            [Int]$AdvancedCompression
        )

        [Byte[]]$Bytes = Switch ($PSCmdlet.ParameterSetName) {
            'File'   {If ($FilePath.Exists) {[IO.File]::ReadAllBytes($FilePath); Break} Else {Throw "File not found: $FilePath"}}
            'Base64' {[Convert]::FromBase64String($Base64); Break}
            'String' {$Encoding.GetBytes($String); Break}
            Default  {Throw "Invalid parameter set: $_"}
        }

        If ($Algorithm -eq 'Brotli') {
            [IO.Compression.BrotliCompressionOptions]$BrotliOptions = [IO.Compression.BrotliCompressionOptions]::New()
            If ($PSBoundParameters.ContainsKey('AdvancedCompression')) {
                If     ($AdvancedCompression -lt 0)  {Throw "AdvancedCompression must be between 0 and 11 for $Algorithm"}
                ElseIf ($AdvancedCompression -gt 11) {Throw "AdvancedCompression must be between 0 and 11 for $Algorithm"}
                Else                                 {$BrotliOptions.Quality = $AdvancedCompression}
            }
            Else {
                $BrotliOptions.Quality = Switch ($CompressionLevel) {
                    {[IO.Compression.CompressionLevel]::Optimal}       {4; Break}
                    {[IO.Compression.CompressionLevel]::Fastest}       {1; Break}
                    {[IO.Compression.CompressionLevel]::NoCompression} {0; Break}
                    {[IO.Compression.CompressionLevel]::SmallestSize}  {11; Break}
                    Default                                            {Throw "Invalid CompressionLevel: $_"}
                }
            }
        }
        Else {
            [IO.Compression.ZLibCompressionOptions]$ZlibOptions = [IO.Compression.ZLibCompressionOptions]::New()
            $ZlibOptions.CompressionStrategy                    = [IO.Compression.ZLibCompressionStrategy]::Default
            If ($PSBoundParameters.ContainsKey('AdvancedCompression')) {
                If     ($AdvancedCompression -lt -1) {Throw "AdvancedCompression must be between -1 and 9 for $Algorithm"}
                ElseIf ($AdvancedCompression -gt 9)  {Throw "AdvancedCompression must be between -1 and 9 for $Algorithm"}
                Else                                 {$ZlibOptions.Quality = $AdvancedCompression}
            }
            Else {
                $ZlibOptions.CompressionLevel = Switch ($CompressionLevel) {
                    {[IO.Compression.CompressionLevel]::Optimal}       {-1; Break}
                    {[IO.Compression.CompressionLevel]::Fastest}       {1; Break}
                    {[IO.Compression.CompressionLevel]::NoCompression} {0; Break}
                    {[IO.Compression.CompressionLevel]::SmallestSize}  {9; Break}
                    Default                                            {Throw "Invalid CompressionLevel: $_"}
                }
            }
        }

        [IO.MemoryStream]$MemStream = [IO.MemoryStream]::New()
        [Byte[]]$Compressed         = @()

        Try {
            Switch ($Algorithm) {
                'Brotli'  {[IO.Compression.BrotliStream]$Compressor  = [IO.Compression.BrotliStream]::New($MemStream, $BrotliOptions, $True); Break}
                'GZip'    {[IO.Compression.GZipStream]$Compressor    = [IO.Compression.GZipStream]::New($MemStream, $ZlibOptions, $True); Break}
                'ZLib'    {[IO.Compression.ZLibStream]$Compressor    = [IO.Compression.ZLibStream]::New($MemStream, $ZlibOptions, $True); Break}
                'Deflate' {[IO.Compression.DeflateStream]$Compressor = [IO.Compression.DeflateStream]::New($MemStream, $ZlibOptions, $True); Break}
                Default   {Throw "Invalid Algorithm: $_"}
            }
            Try     {$Compressor.Write($Bytes, 0, $Bytes.Count)}
            Catch   {Throw $_}
            Finally {$Compressor.Dispose()}

            $Compressed = $MemStream.ToArray()

            If ($Compressed.Count -gt $Bytes.Count) {Throw}
        }
        Catch   {$Compressed = $Bytes}
        Finally {
            If ($Compressor) {$Compressor.Dispose()}
            If ($MemStream)  {$MemStream.Dispose()}
        }

        [String]$Encoded = [Convert]::ToBase64String($Compressed)

        Return $Encoded
    }
    #endregion

    #region Expand-Base64Item
    Function Expand-Base64Item {
        [CmdletBinding(DefaultParameterSetName = 'Default')]
        [OutputType([Byte[]])]

        Param (
            [Parameter(Mandatory, Position = 0)]
            [PSCustomObject]$Item
        )

        [String]$Algorithm = $Item.Type

        Write-Log INFO "Received Base64 item decompression request."

        If ($Algorithm -eq 'None') {
            Write-Log INFO "Algorithm is 'None', no compression."
            [Byte[]]$DecodedData = [Convert]::FromBase64String($Item.Data)
            Write-Log INFO "Decoded Base64 string of length $($Item.Data.Length) into $($DecodedData.Count) bytes."
            Return $DecodedData
        }

        [IO.Compression.CompressionMode]$CompressionMode = [IO.Compression.CompressionMode]::Decompress

        [Byte[]]$CompressedBytes    = [Convert]::FromBase64String($Item.Data)
        [IO.MemoryStream]$InStream  = [IO.MemoryStream]::New($CompressedBytes)
        [IO.MemoryStream]$OutStream = [IO.MemoryStream]::New()

        Write-Log INFO "Decoded Base64 string of length $($Item.Data.Length) into $($CompressedBytes.Count) bytes of compressed data."

        Try {
            Switch ($Algorithm) {
                #'None'   {Return $CompressedBytes} # 'None' not possible
                'Brotli'  {[IO.Compression.BrotliStream]$Decompressor  = [IO.Compression.BrotliStream]::New($InStream, $CompressionMode); Break}
                'GZip'    {[IO.Compression.GZipStream]$Decompressor    = [IO.Compression.GZipStream]::New($InStream, $CompressionMode); Break}
                'ZLib'    {[IO.Compression.ZLibStream]$Decompressor    = [IO.Compression.ZLibStream]::New($InStream, $CompressionMode); Break}
                'Deflate' {[IO.Compression.DeflateStream]$Decompressor = [IO.Compression.DeflateStream]::New($InStream, $CompressionMode); Break}
                Default   {Throw "Invalid Algorithm: $_"}
            }

            Write-Log INFO "Decompressing $($CompressedBytes.Count) bytes to MemoryStream using $Algorithm."

            Try     {$Decompressor.CopyTo($OutStream)}
            Catch   {Throw $_}
            Finally {$Decompressor.Dispose()}

            [Byte[]]$Decompressed = $OutStream.ToArray()
        }
        Catch   {Write-Log ERROR $_.Exception.Message; Throw $_}
        Finally {
            If ($Decompressor) {$Decompressor.Dispose()}
            If ($MemStream)    {$MemStream.Dispose()}
            If ($InStream)     {$InStream.Dispose()}
            If ($OutStream)    {$OutStream.Dispose()}
        }

        Write-Log INFO "Decompressed data size: $($Decompressed.Count) bytes."

        Return $Decompressed
    }
    #endregion

    #region ConvertTo-PowerShellBase64Literal
    Function ConvertTo-PowerShellBase64Literal {
        [CmdletBinding()]
        [OutputType([String])]

        Param (
            [Parameter(Mandatory, Position = 0)]
            [Alias('$B64')]
            [String]$Base64,

            [Parameter(Position = 1)]
            [Alias('Var')]
            [String]$VariableName = 'Base64',

            [ValidateRange(1, 5000)]
            [Alias('Max')]
            [UInt16]$MaxLength = 200,

            [ValidateRange(1, 5000)]
            [Alias('Min')]
            [UInt16]$MinLength = 75,

            [Alias('Tab')]
            [String]$Indent = '    '
        )

        Write-Log INFO 'Received Base64 string to PowerShell Base64 literal conversion request.'

        Try {
            If (![Regex]::IsMatch($VariableName, '(?i)^[A-Z_][A-Z0-9_]*$')) {Throw "Invalid VariableName. '$VariableName' is not a valid PowerShell variable name."}
            If ($MinLength -gt $MaxLength)                                  {Throw "MinLength ($MinLength) cannot be greater than MaxLength ($MaxLength)"}
            If (![Regex]::IsMatch($Indent, '^[ \t]*$'))                     {Throw "Invalid Indent string '$($Indent)'. Indent cannot contain non-whitespace characters or line breaks."}
        }
        Catch {
            Write-Log ERROR $_.Exception.Message
            Throw $_
        }

        [Text.StringBuilder]$Builder = [Text.StringBuilder]::New()
        [UInt32]$InputLength         = $Base64.Length
        [Double]$BestDiff            = 1

        For ([UInt16]$Length = $MinLength; $Length -le $MaxLength; $Length++) {
            [Double]$Diff = [Math]::Ceiling($InputLength / $Length) - $InputLength / $Length
            If ($Diff -lt $BestDiff) {
                $BestDiff           = $Diff
                [UInt16]$LineLength = $Length
                If ($Diff -eq 0) {Break}
            }
        }

        Write-Log INFO "Found optimal line length of $LineLength for Base64 string of length $InputLength ($BestDiff difference)."

        [Void]$Builder.AppendLine("[String]$VariableName = @(")
        For ([UInt32]$Index = 0; $Index -lt $InputLength; $Index += $LineLength) {
            [UInt32]$Count = [Math]::Min($LineLength, $InputLength - $Index)
            [Void]$Builder.Append("$Indent'")
            [Void]$Builder.Append($Base64, $Index, $Count)
            If ($Index + $Count -lt $InputLength) {[Void]$Builder.AppendLine("',")}
            Else                                  {[Void]$Builder.AppendLine("'")}
        }
        [Void]$Builder.AppendLine(") -Join ''")

        Write-Log INFO "Successfully converted Base64 string to PowerShell Base64 literal with variable name '$VariableName'."
        
        Return $Builder.ToString()
    }
    #endregion

    #region Import-DotNetTypes
    Function Import-DotNetTypes {
        [CmdletBinding()]
        [OutputType([Void])]

        Param (
            [Parameter(Position = 0)][Alias('Assys')][String[]]$Assemblies,
            [Parameter(Position = 1)][Alias('TypeDefs')][String[]]$TypeDefinitions
        )

        Write-Log INFO 'Received .NET type import request.'

        [String[]]$AssemblyNames = @()
        [String[]]$TypeNames     = @()

        If ($PSBoundParameters.ContainsKey('Assemblies')) {$Assemblies | ForEach-Object {$AssemblyNames += "Assembly: $_"}}
        If ($PSBoundParameters.ContainsKey('TypeDefinitions')) {
            ForEach ($TypeDef in $TypeDefinitions) {
                [Regex]::Matches($TypeDef, '(?<= )(class|enum) (\w+)(?= \{)').Value | ForEach-Object {
                    [String]$DefType, [String]$DefName = $_ -Split ' ', 2
                    $TypeNames                        += [String]('TypeDef: ' + $Global:CultureTextInfo.ToTitleCase($DefType) + " $DefName")
                }
            }
        }
        [UInt16]$LongestTypeName = ($AssemblyNames + $TypeNames | Sort-Object Length)[-1].Length + 4

        If ($PSBoundParameters.ContainsKey('Assemblies')) {
            ForEach ($Assembly in $Assemblies) {
                Write-Host -NoNewline (($T__Tab * 5) + "Assembly: $Assembly...".PadRight($LongestTypeName))
                Add-Type -Assembly $Assembly
                Write-Host -ForegroundColor Green 'OK'
            }
            Write-Log INFO "Imported $($AssemblyNames.Count) assemblies."
        }

        If ($PSBoundParameters.ContainsKey('TypeDefinitions')) {
            ForEach ($TypeName in $TypeNames) {
                Write-Host -NoNewline (($T__Tab * 5) + "$TypeName...".PadRight($LongestTypeName))
                Write-Host -ForegroundColor Green 'OK'
            }
            ForEach ($TypeDef in $TypeDefinitions) {Add-Type -Language CSharp -TypeDefinition $TypeDef}
            Write-Log INFO "Imported $($TypeNames.Count) type definitions."
        }
    }
    #endregion

    #region Import-EmbeddedLibraries
    Function Import-EmbeddedLibraries {
        [CmdletBinding()]
        [OutputType([Void])]

        Param (
            [Parameter(Mandatory, Position = 0)]
            [Alias('Data')]
            [Hashtable]$AssemblyData
        )

        Write-Log INFO 'Received embedded library import request.'

        [UInt16]$LongestAssemblyName = @($AssemblyData.Keys | Sort-Object Length)[-1].Length + 4

        ForEach ($Entry in $AssemblyData.GetEnumerator()) {
            [String]$AssemblyName = $Entry.Key
            [PSCustomObject]$Data = $Entry.Value

            Write-Log INFO "Import assembly '$AssemblyName'."
            Write-Host -NoNewline (($T__Tab * 5) + 'Assembly: ' + "$AssemblyName...".PadRight($LongestAssemblyName))

            [IO.FileInfo]$AssemblyFile = "$Global:LocalData/$AssemblyName.dll"

            If (!$AssemblyFile.Exists) {
                Write-Log INFO "Assembly '$AssemblyName' not found in temp directory. Extracting assembly..."

                [Byte[]]$AssemblyBytes = Expand-Base64Item -Item $Data

                Write-Log INFO "Successfully expanded embedded assembly '$AssemblyName'. Exporting to '$AssemblyFile'."

                [IO.File]::WriteAllBytes($AssemblyFile, $AssemblyBytes)

                Write-Log INFO "Exported assembly bytes to '$AssemblyFile'. Importing DLL."
            }
            Else {Write-Log INFO "Assembly already exported. Importing DLL."}

            Add-Type -Path $AssemblyFile

            Write-Log INFO "Successfully imported assembly '$AssemblyName' from DLL '$AssemblyFile'."
            Write-Host -ForegroundColor Green 'OK'
        }
        Write-Log INFO "Imported $($AssemblyData.Keys.Count) embedded assemblies."
    }
    #endregion

    #region Environment Setup

    Write-Host -ForegroundColor Green "OK - $($T__StepTimer.ElapsedMilliseconds)ms`n"

    [String]$T__SimDir                  = ('Euro Truck Simulator 2', 'American Truck Simulator')[$T__Game -eq 'ATS']
    [UInt32]$T__SimAppId                = (227300, 270880)[$T__Game -eq 'ATS']
    [IO.FileInfo]$Global:SessionLog     = [IO.Path]::Combine((Get-GameUserDirectory $T__SimDir $T__SimAppId), 'mod', "$Global:SessionId.log.txt")
    [Regex]$Global:RxLineEndings        = [Regex]::New('\r\n|\r|\n', 8) # 8 > [Text.RegularExpressions.RegexOptions]::Compiled
    [String]$T__DataHome                = ($Env:XDG_DATA_HOME, "$HOME/.local/share")[[String]::IsNullOrWhiteSpace($Env:XDG_DATA_HOME)]
    [IO.DirectoryInfo]$Global:LocalData = ("$T__DataHome/TSExtModMan", "$Env:LOCALAPPDATA/TSExtModMan")[$IsWindows]
    
    Write-Log INFO "Session started. Session ID '$Global:SessionId'"

    If (!$Global:LocalData.Exists) {
        Write-Log INFO "LocalData path '$Global:LocalData' is incomplete. Creating complete directory structure."
        Try {
            [Void](New-Item -Path $Global:LocalData -ItemType Directory -Force -ErrorAction Stop)
            $Global:LocalData.Refresh()

            Write-Log INFO "Successfully created LocalData directory structure '$Global:LocalData'."
        }
        Catch {
            Write-Log ERROR "Failed to create LocalData directory structure '$Global:LocalData': $($_.Exception.Message)"
            Throw $_
        }
    }
    Else {Write-Log INFO "Confirmed local data directory '$Global:LocalData'."}
    Write-Log INFO "Environment info:`n$(($PSVersionTable.GetEnumerator() | ForEach-Object {"$($_.Key): $($_.Value)"}) -Join "`n")"
    
    Trap {Wait-WriteAndExit ("`n`n FATAL ERROR`n " + (Format-AndExportErrorData $_))}

    Initialize-Ansi

    $ErrorActionPreference = [Management.Automation.ActionPreference]::Stop
    $ProgressPreference    = [Management.Automation.ActionPreference]::SilentlyContinue

    [Net.ServicePointManager]::SecurityProtocol     = [Net.SecurityProtocolType]::TLS12
    [CultureInfo]$Global:CurrentCulture             = Get-EnglishCulture -Set
    [Globalization.TextInfo]$Global:CultureTextInfo = $Global:CurrentCulture.TextInfo
    #endregion

    #region Assembly Imports

    $T__StepTimer.Restart()
    Write-Host "$($T__Tab * 3)Importing assemblies"
    # Windows-only assemblies and P/Invoke wrappers (Forms/WPF dialogs, Win32 console and window APIs) are skipped on other platforms
    If ($IsWindows) {
        [String[]]$T__AssemblyList = @(
            'System.Windows.Forms',
            'System.IO.Compression.FileSystem',
            'System.Data.Entity.Design',
            'System.Net.Http',
            'PresentationCore',
            'PresentationFramework'
        )
        [String[]]$T__PlatformTypes = @(
            'public class WindowsAPI {',
            '    [DllImport("user32.dll")] public static extern short GetAsyncKeyState(int vKey);',
            '    [DllImport("user32.dll")] public static extern bool SetForegroundWindow(IntPtr hWnd);',
            '    [DllImport("user32.dll")] public static extern IntPtr GetForegroundWindow();',
            '}',
            'public static class ConsoleHelper {',
            '    [DllImport("kernel32.dll", SetLastError = true)] public static extern bool FlushConsoleInputBuffer(IntPtr hConsoleInput);',
            '    [DllImport("kernel32.dll", SetLastError = true)] public static extern IntPtr GetStdHandle(int nStdHandle);',
            '    public const int STD_INPUT_HANDLE = -10;',
            '}'
        )
    }
    Else {
        [String[]]$T__AssemblyList  = @('System.IO.Compression.FileSystem', 'System.Net.Http')
        [String[]]$T__PlatformTypes = @()
    }
    [String]$T__TypeDef = (@(
        'using System;',
        'using System.Collections.Generic;',
        'using System.Runtime.InteropServices;'
    ) + $T__PlatformTypes + @(
        'public static class Crc32Helper {',
        '    static readonly uint[] Table = BuildTable();',
        '    static uint[] BuildTable() {',
        '        uint[] table = new uint[256];',
        '        for (uint i = 0; i < 256; i++) {',
        '            uint c = i;',
        '            for (int k = 0; k < 8; k++) c = (c & 1) != 0 ? 0xEDB88320u ^ (c >> 1) : c >> 1;',
        '            table[i] = c;',
        '        }',
        '        return table;',
        '    }',
        '    public static uint Compute(byte[] data, int length) {',
        '        uint crc = 0xFFFFFFFFu;',
        '        for (int i = 0; i < length; i++) crc = Table[(crc ^ data[i]) & 0xFF] ^ (crc >> 8);',
        '        return ~crc;',
        '    }',
        '}',
        'public class BasicPluralizer {',
        '    static readonly Dictionary<string, string> Irregular = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase) {',
        '        {"man", "men"}, {"woman", "women"}, {"child", "children"}, {"person", "people"}, {"foot", "feet"}, {"tooth", "teeth"}, {"mouse", "mice"}',
        '    };',
        '    static bool EndsWithAny(string word, params string[] suffixes) {',
        '        foreach (string suffix in suffixes) if (word.EndsWith(suffix, StringComparison.OrdinalIgnoreCase)) return true;',
        '        return false;',
        '    }',
        '    public string Pluralize(string word) {',
        '        if (string.IsNullOrEmpty(word)) return word;',
        '        string plural;',
        '        if (Irregular.TryGetValue(word, out plural)) return plural;',
        '        if (EndsWithAny(word, "s", "x", "z", "ch", "sh")) return word + "es";',
        '        if (word.Length > 1 && EndsWithAny(word, "y") && "aeiou".IndexOf(char.ToLowerInvariant(word[word.Length - 2])) < 0) return word.Substring(0, word.Length - 1) + "ies";',
        '        return word + "s";',
        '    }',
        '    public string Singularize(string word) {',
        '        if (string.IsNullOrEmpty(word)) return word;',
        '        foreach (KeyValuePair<string, string> pair in Irregular) if (word.Equals(pair.Value, StringComparison.OrdinalIgnoreCase)) return pair.Key;',
        '        if (word.Length > 3 && EndsWithAny(word, "ies")) return word.Substring(0, word.Length - 3) + "y";',
        '        if (word.Length > 3 && EndsWithAny(word, "ses", "xes", "zes", "ches", "shes")) return word.Substring(0, word.Length - 2);',
        '        if (word.Length > 1 && EndsWithAny(word, "s") && !EndsWithAny(word, "ss", "us", "is")) return word.Substring(0, word.Length - 1);',
        '        return word;',
        '    }',
        '    public bool IsSingular(string word) {',
        '        return string.Equals(Singularize(word), word, StringComparison.OrdinalIgnoreCase);',
        '    }',
        '}',
        'public enum DeleteDisabledOptions {Off = 0, ManagedOnly = 1, All = 2}',
        'public enum ModUpdateState {Installing = 0, Repairing = 1, Updating = 2, Validating = 3, Reinstalling = 4}',
        'public enum ModRepairAction {None = 0, Entry = 1, File = 2}'
    )) -Join "`n"

    [Hashtable]$T__EmbeddedAssemblies = @{
        SiiDecryptSharp = [PSCustomObject]@{
            Type = 'Brotli'
            Data = [String]@(
                'G/+FRQdixjiAAdb84Clhx14CdAd3TfCqpxJFsHEQQGQD4v9DAjeGSG9iPUvTFhzCImorE3dydSkz1I6yEsd2o/8t4hG7dLL8hINd7htR8acOpvkrlOlb3ih8coTGPsn14fm5/bkv7nt7yzdgozfSweihgEWm0IpCCzjY3DAaq',
                '8FI9GP+KDN/lPGzjfyZSkBv61u/N+Jrs3eH2ezNV1RlqlhUM4ogEk8zipAkJAD8//kr7wMe8mEE/p9dLxrR7PpoFxUiZmXOoekzaRvrA+lyl6T0C8KL8MMiOC2z+zN9hUCoAPJZ90vDj5RW5zXjmi3jmPwfADiTqy3LgQ6P1S',
                'RXvWsIELVX3/36VFp7tdud15tcwA4TDAqHPFbK/2/Tz3buHXjzP89uCLvlor4z45VDcPqkT9GM5j5pNPM0hpG8Bn3U/6zYC3LA9oJs+e+R5QBTReDvaAGoCkEVrhBKwqLP6VPFXago0xQpiiJlEei/bnoHuwElGaV808dHTSj',
                'RzYFwCPnp8BVfXixZj52sy97OBiQw7MPAELicYTlj7C5UWBWQFrDAAhhYmAFoaAdVcKL2bUDOFrBYAIlAhEqBO9Tk7B2CtgQSTiCMf/7/vkzzc+zZzqwBDHAsIWnQDOPFolqNLVTapE00AkKDcPt90/9RemjuebqSPBKHNHlz',
                'p/yfTX4PpTe1u0OvjoNEKIyrQiE8RqEUukboBdB9O3/fCSF2GUMtCs5v9u6VBEIABLXdyDezodatfK2DKggSPBn7y2/B4if6wQI4wOPHTgEAIM18kX0AzelnNDhWXXtPkaKds6jAWnQodNA1rcfcOSeySit+ZDpflmq1FAoAA',
                'MpuBooCi+zTJ+wEAAD4BsFnKEkcMB9AAQDuTAGYAUMAQMcMYIADAADnX6IAzazG7wHd0LIZaYQ98FO1FOlnV5vE87vXJUAFeOUnUOnzscwgikWK5oWyGIRFLVY/1GV3uzNenrDx0OV2taB5MASc2dcyXD3SDl1tdkcLoGo2u+',
                'u+RLVrBq1/dSqb9zOAwTv1BKC6HiC+Vw2McywAtxvMsPPKec6KMCOsSMYvYC9j0QBSdKsAOjIAjW4tII1cDWhobFlTqzcrirdyIEKZFZPGKFuxaSzPijPjrHgz3krg8tG2MPOjAW4w1vbdT31uA7jWJ7p2mgYr0Uy0hqfDedY',
                'Ic4SVtCSpJ3/yAPidx6MlAQjI2+MArQ1KtwDQVnQQgEY9sWwB6KQA6IdQvttJAuixmGGMRzwhxucTemKM0kUA51YGpE+o2wjQzxsBLjfMawK4rR6QNm4PQOpisDDL5xSmrkgkgCULJEHT8KSB5IXGMFSd9B+hAshvcGAQHSzO',
                '7glIlzUwwHPUJ9C1EC4Cz2u2NQO052TOfJcFHKcCdK9GKQ0R9XD4A/T0JFucIsY3ogXo5AVIBwFbXgyBPd7nAb/JAEhiw6tuBCR/YZutIWj+8zBEe4dT+kifALr1BqTBg5/XDHBL3kIA6xUbCdDJznmCzhZPrpNGCzDTRhaw9',
                'ok+Vy/Igkwd2swwAz0sT1RbGpR1PU9YnPIt9DqqPyD1Cmu6XmEJqNUkWXjj5A4Nsh58Rya/OvqbARgIJs5QfaWwBGZ21omvNHrFoxkhl2C6lH8e6vAG6H6GLLgXWjMvAM5bMv8N57jm4gLoq0w+7QpbOSwqRjSUo/tajgpSeE',
                'NGT/TCHF9tJVqCAboRHXwaeBA+PwVTtq4zNep/VtESBtBdkAXAaIwlLzAaAPA4j8P2DGBATssY1rK/JXOPSslOHuDuS1YACObsfPQbITsVQE0KeCXA7wDvEBAC+AWBeQBbAoxNAUcCxAf1tr9K4yQPDh722sQuDfCs6D5C3F5',
                'VBBoA5RE4DQhMATYFtkVgJ2xMXIRY+56EafbHsJ8PwKdnYf9AzyYdXlTyA1xy9kfWsmeyPLvLEhXEUj+DOPBg/lps9vtMLPc7J3b67RZb/frEE37NYrFflljrFy5W+4li/Xv5gAH4Y7ZAJbEB3lgQYqPfMzBk/3BOmbz5LYcl',
                'En6dYr9fYbIpghj8LMkgiY0fj1vE8Qdzg+BuMfpdxB1ix3OwZUVY2ori0mGftFyuzTkuE7vLZWgNLvLhFzq4QsGPijUP5h7EKr+3xDp4ru0EEv0PZhWsgWe553ge3CX1rBTbPVOSbemCPani6QMrmR6fG2sl+hIEhNy+a+f/w',
                '7FdAB7nsUgHsCBvzQCt6UThxYpXuf10X01TD34D+a4BS3AvmhbcBbMjM+RWDgWkmrqSAOcUVmobkf+FdhUDzoYpc/AAncIBqU0+zAH6aBkGSJ3C4QHQ0QJIV2znAMXkDdAhmgv3tPKWBWKYV6b69rulI85qGQxZUDM5RgBSVJ',
                'zYqVjGJ7hkFcrpV42X+V5OXv7nQHVPT2W6RFUfiiUBno9LAb72nwnq4iA0Tkag8Kqf1dv/ghHLvaQCjfZ3ANcWEo4Mt3dWALIA+wKwGPCmAD4XwDUCemBj4iKsgwNwyt4GRgKf3gC0PptYuLHJ/zEAXfF6YhkG0CkSkDbJ76q',
                'CE4s4RyLEkyRSbCBWMY9EiQ4SLSpIjBhLYkUEiROeJP7OjwmIDR48I3PfqUHV5uWMDIfX5EASxWEyQgySJLGcJAsXSRETyUiRR0YJGxktAskYoSBj7/xbSLr4mmSIt0imOE5yxBDJEqtF9rOwzkpzQy/yqtbauSMXaOSQfCOR',
                'JBjBJM3QidSKnjsoP3TFvX95ubgd7WqqwYJgC3s6hrFYjUyN8RQ9IsPiXZIGRFenmLrzE5d+EcAA9gNMKfCyAjQAAGAA8YBXFPA7Sh5u25GAv6Q5XC8DzsRYJ+lhOZc4xBXt2Rj/CAnJrleH4gDQaixrtkGh6jp7byOwZakRC',
                '33wtd/tnO7M172u0jP0wCYjcz0MamuV4L82CiCDgS3bG2b0FhTj3i7HE6xhH8XpiiUcfKyvy93sRxXrzwF2GEeahu/8YxxBt64w1qr9NRIOCI5orqWBfiq4pUXx64roh9zld3BoHg1n2EzFHCv7o4hbu/Y8dnkhCWE7VeRY9f',
                'Qoy28cILY9qx7P2MGBSrlVX2Ly+wBcnwLOnqOKbW89XLIlCZAeDwEAALDN4Qw51zupJT2p0FXs4ws0JgNSzxtUVpPMiwM91VPXYsA5pgDSkrPEA1LPicZalSjz615P+My1EnDiStY7U2xjLXOt9acS4Od70j1bmUuwsdTQx5/',
                'iGmUtVa4RzQ13cjCSWaWqNaK94fFcjaLqNaK74ZiL0fZ9oprcSj9/J+8gAK12rDjLGEC6fBcAOTUk5NWU71zJIwkgnEqKbKyH+bt2AeaRrDwAu3zg/7razxD8iHfdQ07fnawn8q49FgB0PzvSfy/Wwjna47dMfFSGgf+oNrfy',
                '2y75eQCJSJ7HyCjFwjYI2p033WMrY6GXmtF1kkzi7cCzw/RBX88pjp/rfPvU2FLwOJzhb6rLsYf5TP8Dxi1OQ8XiNFSfH1oUF4sEvE7l3Ho+H61zVJv489xm5phFobe+k7k82YZA9U9jr+zt39f7Htg/lyUe/b3qnsKAvKdxr',
                'G13oB5PY0MyPVxDyd+jSbMPdLz+4V0vkx8DvSaNmBQmM0mma6MLS4kqz5anUL1uef8Ra6iknjk29jP/N6669bnuVNT7TFpcGpNfQm3XAK/TVngD7+Tvx3Jz2u5IYxqnepdB11d4dOGWCT6LaXjat2ajnY4a7hUFkHJ+rBH8wd',
                'sLhrBMTlDhDZKp8dUbAIZHvkjZhlI4QxX1TnwiDj6SFp/aHG70sFzPYqKJrOXTrQlo+YLVwkJ90NfHV9yQW19ooL7o5+OHN8beOdxUORITYI78oihRP/T38Rc359YfllF/DPAJwFuyVLrTQ07pgJ5gH/VyKausCnKvwzYPkDo',
                '9a8kHpDMePxbzXAXkx0vGY2QRXoiGvG6Dkc8cRklFpz00YI0E3nAvFwX2MjQwMWWDj4nc6VfoU2QtyKHJoRhDTYmeLV3fdt8P/y6mCnE4rFjenKXPWSOYGtUzp3Db9yUhd0esaTVYRSOYAqIWqccZT6vbilE4+1D5RuvFvagq',
                'dnjM6hJ06chkFnfOY3zYnbZKpu+z9qNTd//GYV72Ozw20+BONSt/PyaFkVgtwKv6qQlkE47QEJcmx8rcX5ZqyKQYXnXPmUmKA2tYT0OfdvpkhvZi/TB/6ezAzV86p6jFLjzZigBhzFFnfYHmrWAaapIHP8E42UfBTzBffzSCo',
                '758Ga8pPScNqDKmpIZno6XRtJ4t3XUJY9JBvHmHr03trc91fa7v86QcNspmjQ5bI+Ybbk59scMiEvjLOSpZfeePBrhYRh0lL+psWA8YQ+Rz+RrTHAdIF3xh3F0dBvvBwu2eXWvhvkOX9wMo4f70rc2FL3+nPa71Eriek9aK17',
                'iJIT8hXqDTs1rlWtU6FkL/WqAQj9VA4uUK+FS/SuD3ZlPq2niADO9MArixHJC+ugrg3BC2TczVL/x0bMbCTF2lvqDVtKThjiqAmk46tWYk493MZI5mJcs3E8xO9kizOT1nDOauclk2jzy6zCefbgsosJBCiyjCaTHFzLCEEkt',
                'Tqiyby+JwFeWdQ0K9luTLsQKQaksUIMUytsDCA9bcQgHrKADWqQaQEraA1lZGkujDThF3Tfe+URCbpl6Lwsjqj7LXoEk/CJG7D5RDJBfg4guZrmFjHSOYwrsmdapEQywneo1XicY6FXSoXkmMxZvF4nePWD9qqQWkL8YAXLmx',
                '07PuOkAaxwNSLURfomx5LFEZkS1PiBz4Fie31b0Ly8hv2SJ3eU0H3DNN5XaojMi6o7SWMF1WsPaSn3DX3hPRNlED9D56cEdrHWG6rgpjduOmJZM3V2c3O9wx7pXHmpfRA/eErkQE41uH1B2rzQjjsY7NoPJdAgDcL4SP4Jo40',
                'DCccBXi/r62bSEicjVhK6/UK7/eJVGlYH6sBbqezddB1B4/aFI0K8NUMK5WTKltzjlylWhStahE/bxLrFOJoIJqKHkWFZ/d8e65R380RO4E92LZgYucT73b5h5gU9df3PhMdCe6j/tuMSZRb/dw9x5s8/zZp8E9wr3ju8NopI',
                'HuJPcGBj1/9WlyJ7tH391GMzW6U9znwBD5KVpWyMjttdu8b5L6Mrd3gmJ1mJxaAMkD3MgPh0EojNqYcDXG0Xr4DbSN7YtMDu1qdwHhm9/s6wSjK9uFjWQZH00/mC9jxjEU984FaCflofi9zngMpO0TgOaFD9eXR+5Xxsl7n3v',
                'Wve49YSFRbYBr2Bk8uORXAcip98ToGpkzxJfLnOLcugSjVVQYHR1HRNquLx3n1Hn44KHCYikOGWmj49ubE8HGzVVlmCGZ27bVKfa+vRtB5tafB5B9Ob1SXbTHhLHOljZgCBLEHmOtB+dxLDX+8Wdn7rptUj5a4l3Y/cfqHF0H',
                'JbGXJ9xrMHjw1jHr6Rl6KvOG+DMq7IHDtmgXBM+wpM/1JW+sPXZTDkH1gtPFqQMldf07evOu/t1j3Efd+xe/U4r3l9t1VDyTZva8BwAuGuZVCM3ZJ3Y/BdDPK+21cU9EPq8CuOUPfsaxl2qZAki1QamHPugZy6E+7HDx5BSjs',
                '4nmis7OEpvgJt5lLrHFnWmr1UMYnwVop5jjuVRnUJl82gjWfcaeY07reZnT82+ysNqPr1uOAnSjkLmW9VxykvtpgHZsVH1zLCpMM2VqtvUUkpiY/DgZFfn5MUbZwmRYk+A5fkx2GeL5zJXiBO1leqjwKTlUBSC1eePuBqQ6ae',
                'Wmr+XNx0RrUJ96MldR55ugF5gyxbU1Z7xUPQXpPUzmBN/wIlo93fwAwtBGQURqVEd0Wgu6NlFEBdtJg309Z+k5XNieX30cbnIAUk10OItnlnnHVEAKcGWTW3uCunvBJyFNGN3TqkcVZVHmDDK37nXHdAtHdMwIT7VJZlrCrDP',
                '9+8lilNAEk/ZPvjQF4A2eB233QB2znQeyMghT7g7sAiAjwPgNzjmBqACAcQ+jz6ne64TZ55Vv+GmZr2qYOWFSOA2Sw+PMmS8Nl5zKT/0vtjxTCmhYggBq33oJO9a8Nk404CNXAr/zWJgAaSCn63T5oYeeRumrCecMlV/BsHsq',
                'Uk8A8DoCOgNIAF56wK6nB78wZ08aXeYd9VrWLDV4O+YC0oYaBkzahsAY6p43TQMmYDXjlLnBryXqAYxB60xmEBhfT6s1mSZGGcRjnNEmxPmSxTedQjFk8AzYM3AGfrgvZTB0ORYA0lH3EYCKr0tNHX2AlBT2UMdCQDpfwZZrb',
                '1fSORHHbmZZZFfMXFR8N+WsQwvQeGLe/v8pciwfmvLU5wrIeLAgg4AAABVg+kUxcTG2OFt8CgDw7ADzGUDIF8CaMwDzESDkn5ZyzQHguYuBJQEIebgCcZcCOkDI/3P3bgDSHFx1X3Q32B3NAACAAfLorr0RCgnAP8kGAxDAaE',
                'AIoAVwEvAugEWAWEAvgAVkALSAoGoaIgICFDgQm4EFLQEem5fUv7UpPirMes19ubXwnNPdftbRyrudr/u7ZirFgIRh2M/PXLGbH9s60XT+Qtx6tiK/l9CuKdNgR9VHhv9A4RdEdSaOzwAqbzZephhL7PT4yV89egR3yTMUN0I',
                '0r8eHAd8a8HqYraa453PgDbMTW4Uod8P54DDWFwGll4Yi/4bCUorKSAXxuqEojQXeAgMjvRO+Y5mf8K+2Y2uatKNoiWtn/M0YNNuRF93kzjUTyx3rEr5Gn0Ls7YDjr2w0ds53naK247smf0i+FwCGpQBAECQA3QteM5zRRqc4',
                'sxRYGD4LViJHtSGamp90T4fzdcQz85AsiNWz9dFwezUMuHPePkaJPfktfAHGKlPm/DBnGCc3O+OQptoPxs5EpKvzW5POZGSol086RyNbS6mkkKNdTndmIc8UcXXmIV+PdHcWocBUeaGzDMVmMrMKJeaUlm6cjrMIZdgWyj3Fk',
                'ixUeprvt0+rPZMaBlWhxiEemK9PhD/XSjeO7NVn4leOAoG4FMC449igAyGN7V4BmN45S6tT06qilSZ4iebZfCKt7tusTEqwDhdwku+IuIQS5KINk7gD2Mi5IqZhI9bQi4DyFvAB81mMhDdEJhGWMkhDIDQ8oMJufqjkUZ4TOM',
                'xnJsEaf4prJ/AoRqm1SEWmvqFz5Z9PMgazxCVHTgkWQA8VBTqYF+ucoqwcUTs35bWiZZOHm7qeJlO70aCFpCFvSl6SsXzRQj3gUbaYvs+Tyx3gb6py2JCDOrEvAIlIRCISkViVuAjYdXPRddpcdDdsvTj0J4rOKtdobjR95hx',
                'VnvVSA/aslxuvP3czd9pl8CLPn9fewrfbyJ3M1WfiwrEv17KcoqFdXVKcq8H6HImXyswAsKxM0Gzz9VqGjtHsck1xk3ZfzqBT7drnnCvPaBuL2bJyDtWLJ51wSUPBea6trFGcyN0xbVOccee3KtUwHq/6RvVjHtcdGfWRaI3i',
                'K/E2irt+Lm8CfvRrsjlzf036q7kDEYLqeK+L1Cnim5NBFJDrvhsdnG+cqXuFSgjWMt01WFPjzpXGUbwy/biVqDvuT7+wH5uDVKrQpSru5U7NUGPOmXPmlsR/VzdagzVPs8o7rcXmBgSdoXdv8Qs/bB3MAwAMsLe/ahlvrOA30',
                'a0gGOC1ZyqXN/PeT0QjC95Yc97/oqWP4INX8NnyvTYJfph5/lUXAM8LvF7PhFPejQWh8UIP6kLQf9F5FYbkiz273DB8Y9OqCKy4xJh1VvRdJmFVNFZcfu3Fov8Kj47Fo/VKd1M2rLjq2eUNh3jNdZSEjmu90L4puApDTaPgf5',
                '2D2cag0Z+wVLwiPpYOy/VewTKxyaO0bPzlLywXa25w1S8fHxjVV4i5N7ImFUN3k0PlSlH/zPZ3HH6CaaEKzLz5PqsK/rfYGFeDLxwK1WHmrd6WTUD/bbeuiXjqdmdWNDc0oOyOsQOWLixCE1ak5jwRIzQj+c4pc9oijfoMnPC',
                'aJkn4uU48tYlAn9f45pVBMLt9WVnKjVpfBK3iUt3q3A5rxUaxP27FYJDzNvuRXWJrw3Mys7INx63deRmydrwqByvbcd0m+0ies8n4So7Mwd31HG8d+NFLvHXgL9E1dQJFYvilE4q7tvMuMrK/Wxd8JLiyC8E6RWRK1BZDCElI',
                'yKTtRkm72ZEpdrUrWkZLt8q7thjiUp+QiaMtoaVH911bDHGZlpCJY35Ci8Oyu2KGOLDuLmQCt9VzvDnxhJd4c3pKdJdTcQizCaY6rS6XgV6GuPDmbAKX98zts1iQswQ3bhx7yXmEexibdcVCL37VKN04+S9docYZZBq4u7GlA',
                '6BOaJrO++6rzqZagKuNh60bhJlYk6vbNhvfibZpLkz3zL33lZ3CfMTBT2qX0KfFpjBXWGSJt+MyYYmTvkYDxTL3UrzaKazgd6+7wsFilSJ9V4eENRa4IJ4t1jnn9fSq0O+nzE7eWRuU3ZezyWdrE8v9lva3hC3qXdL/KGyz3o',
                'f4h3cY8lJkxUHve5K63O1Wti8N4hDjA5oSs7iXxcg+Qtxvgg+FTTzILtuPFp/yhGExR3zGIZ9elYrPuenPqU58wW9ZtGoWDxn2oBtbu3hEsq71NPEYu7blAvGE50ydry1P+SJb08HyrFMPj6f7g+J5D/dEOBf9inWVNvGpHhG',
                '/4Uitnne8LUKWh0V8FAZOckq8zAcZnPd6GfXj9sPGeZWCoqPa6yiHDBkA7JyMMZct9KfktvMtHILty1ctT2zNyYur4lUWQiq/8DtYCX3gOIsF+NiaByH+v8i7AIRvU3gFAKDTUuZwGP//sFj3uwDH3gG88Qp1oiZD1rdk3nnz',
                'Ev+xYrzcrcrhHvnYYg2hIKfQv322LgjHM/OpYZXvpml1uuxvpmd4k0XL16DFvMGAdY65/seQQaT1i2Z2UeewpjmcjBKx8rJwfAUutQnk6krhoxIigg7xSEE68jEOdaUJmFVWAlOhgmf5G8W/uh6qcHw268Jbp9dOhHqsmgdPZ',
                'k60r9dShBtnY6LjFM/+WaH8Cjwdmb3LaD9v32K0ccs78AluBUWU209/9Ad4Agj+a/y/MeRpUYAGVwUTlbmetVJT0HvFkibSrkuUNd4ywSTL4YftDAeS0WQqvvMZpDxBnDaHRJBGEzGqGBNVxlTV5EwmQZBR2zHLQKnn+PHIku',
                'qZMKv2YliorPLVVApUeuHaRJA5ipva5FK7C6/gmcW3eKXafBXq5g4fwPiCFdQtKn9HzCxfNeFN1blV/5H+XxrfsNUEnZlVkMPzMHYT7drkb7NrOBAe79eyTwcPks8qCDT3sAqiEQtXYfu6je0kv3s320R2L5azKuLZtqRrZ36',
                'CnUWuz4vmeJBf73YDkjq5rNYxsAFOMWN1/JmUa5uszuWicDabhygTF22cJzk8dyJqgMLknHlZ2kQetzVWC1YNVFfZkl5WiPZw+qYmCYaVTltbfVDv6vD6U1s/lneeXn+9Pokfu7ZvHdG4G8W7OO739S2bqr9mUNpSvInt4jP4',
                'E14Eb0FZUn5Bwi7BwW85kQU7h1Bv4jjf4lAXyz+nv0fiobEdyW8Pd87Ys3vRBFBppNPGUxdvDv56mc0Saj6LxaKsEGetRBsk22q0QWn2yHJQnmcVOaTMcZXOqHVRvVc0elOr6zq8z+4TTl/qdcNMd831nT4/W+IPK/x7tQaof',
                'rxNJNtoDfKcW93sXt9dNQYfum8NgdARQtiD5efOEE0ZkCSBmtFy8GfDMMFLLgZKPuAhmJ90IQpYrWCzyyjPyHRyCkUfFZg0V9OI+hrq0gLJXFqNDXXJK5rSm/PNNreqOzDmMTHDBCoWc2xs7BPV11CX+qabi+UW4VcQX3pNLe',
                'zy9u2DOBp9Qgu3PQ+odz2l8MRMhofNk2QkUDLiJElGTNI0TdM0TceSkGXZWPezZ7XaNIVpKarVnrDQd+buql6vT1drNBqNxjMd+y7NkY8HzcdddejQ4alQEoe61DcLuv8lAjMgCFEACEbMB4QI8TPkQUmKyATSS/rCurAjHA+',
                'XdU2f6oEekYrxZSzMCCaLqWEmMI2Mg5nPrI2D8Xi87M98w/f9k/hTPBKUVbOebBI7i+1LTiTnk1dzLR/my9zMw/wjRc7AhXIJXBpXwlVxTdwsbjDdn55MZd6Lj+RZEBwOj6JUVLTUZBp6Wh50DGRGej48+PLkx0sgAxMgffbl',
                'AJvmNwZYe6ezerhc3SqqVn9GceRHP8mvKhd/ftuVQsF8Uz70bHgF0JoqLGfLe6bLS5Plu4U/mqROnTp16tTH6ifwWcriFl6Hns2vlgHBzlMG+8GXODyegBKIFBQUJEpKSmpqGmpaWjpaMpmezIMHTx68eDHw4s3Ih5EvH358+',
                'PMTwE+gACYBxjEpZ1IhSKUg1ULUCFEnzHhh6g0z0TCTRGgQoZFVE6sW0VpFaxdrslgd4nWKN4WNnU2P4RyGmyqJSxK3FL1STDPKdKPMNMYsY8yRaq5U86SbL90CmR999o/z4q/cJNMt9RksoZXMI6vC1vBkuBDe0kf6jf4ikT',
                'EwoUwCk8aMYzqZmczyuCW+GC/EDxzADiRTuev10xQTpf0MTHLpF9CA+wqI7y/wM0D0NT/7nfMd9j0P7tveu/PV84PybLZadXlpDs1EQUyCfcu2hVzbHDR8S7r5BFvytKbk2e35LekvAIC36G9fnp5+H/6n79e/h1PgjxYPjyc',
                '1M66/2fqB7YtT8BDOYJG4gb5t+4UzLJuWyOsCIEkPSFQDkmRhNEgQhJHL94+fwnKcxcaEwAokJAN9y3mIKLGXqcCn9m70hy6/Xj/Sw7x5+WrsOY7/dNsTAPMh9suOzMf9+dMXYLVVllePg7ecTrVq1qezfLk8Yw6Xb0/XafSN',
                '+0eLqRLjR6ls9KgRnKWC5hhowCyFp4CNgXRVWqu5Y+8xxUl+TxFeOBX4YU68gYmCTGFhNTBJfaVaNfTd5vArLglUJmUCzH/vStxstL5gGNENWXsjZkBnkUUdYRm9SrS2iJDGkckwuA2jUVUjP0ATkCksUNg2lfhKtWrou438J',
                '0hmyrzMgfn2rfk6PTnOKDTKoiyg/gJTHz2yK1p1C6OWU2Zzz4E2w3q3ppTi7pCgKoQLD1jYoGwzF2Utiun+7bLu4iTTFadIZBq2md1bi2xoGs1e1bFooVmL/lB3VfSjm1FkS5M+DAxrthbzoen5D87SWoXwWaFhJ0Tj1lhZF3',
                'WAqbWUNsWhImW/Z8RVE3oMl16zBhAm6SJ5LEDrFJ2ie32XfNkfITfxnDpjePktRnROsSfPeX1dk8unMYNeTjw6O/AW/157RHBa0DExN76kNAJq8z4yRoXmLN3HS6fK8LvUtKblh7EqktEYy3U7tb1feS7KMYTmqNmSekmjpPk',
                'kZZ7QUiXtkk5JN46yg6fOVBwE7VUerXV27PvOBFmuPCM1rbNy3yrOgI5nniCGy+tTaRfS04+DE2FwPUNSk6BbGj8+X7fapkrdUSsK4zWNgtAGuWxJyJOHkT8FIGZ4Dr01PplUmCCrSYOMJh0/bh4IXPIQrfoM6ihhNog1XEqm',
                'VfcQMouxm222w1INlMdUWK6wsmojqepydZx5E0B/HVQrdxJsBXsaFaYe2dbdUqIiiUeipsA5FTEobFvRAgClCRZ0WbOwV02JfTFANBaQMs+vIgMnZmMOavae9+P2ltIP+4lF4A2I6dIh/G5fS53+IC9PWmeiJDERFtLUNOP8i',
                'cAqpgvEaYkwLFGvSePieKFkk73DwccdBr1d3zlMO2iO7vsuzUgqYUgAk40b3NeqOg0zyxOEsnRg5eCkB6YlVkjTHrMjB/vqVcokZOhOxII6f7YvK9frDRU6NeFR2ZtAwJxcSermUoSQyXEWXrurUGrIeTGaySoF2nUoMmZn/g',
                'g8u+46i5qqiyxGBeU5TsckteGqHAjJytPQEdT4eSAxWBbjFrGUSXAbtDyUJqjsuMGzKpzBZ9uulJ8C6jBI+nfi+eXjQAGC3lzFlVJN03bht/20XzuXWCfqIbiYUp4BpLHBgiaW67rRMerRqzNjUg22iLss9iBb3IJPJXOvEmQ',
                'nxrHJOpmiHcrRM4ciaNLqoGLcw3XgYszQLT1U3XZsPNpIShGAlAesauW9R+92PPHQXCVtCJFcm4D7j0x1/KAkVfadzzkNSZQfk65nAuF7ps7K/2FUuUdoEai5QS6gPdcBgYiyGaF8HD22/neDwLnNLSMiKLathIsUBAPqjBfO',
                'SrajOjUgp5r8IKtqxyrL/rpNAmOPbPY6iBvEFCzvm1h+pWm6JoXI3HADhqtQjg2B5O+/bNr+2AdJdijUjOy6WrVqP25Soe6xftxkBin4e2rOlcNGGODtiQEk3d9IgCHUIK2YICnGBwdQsDHCjhwA3KYg7tfcJOuE8stWFSSJk',
                '8aEOdJy9ojk38Nzsi95x6KyQ8ydB5Yos3shYepnrSsYJ8cwLyPWWtgNCy5cydEMPswO5J4jU/FNbRzqUyoLc0oLfd3SOdx+lIiCDVGYjg1Mopu4I4QiL+NH7NCm1Ebi9mexw8KWTuECYuUd8QkVwN527AcfHY0LPz2yichyxc',
                'TWPpQTjrsAGBYpUh2lU6qoNOfpEkdAJKUGYZhIoCVN8ubaCqmiMLF/gFakfoqk6twz3+X16qQ/Y7IlFzlQE1r9l8LZpasj7Z0s5tx7aO/6gxdGjPWDqrq8ZtmaSyeuBmflOjTtDlVXHrvCw/YW1wA35To07Q5V159q3V/VjaG',
                'N16omO09ozj49hkcSawHkHbsYKj2AyVB1cP6BC3Tcwueco6E3TH8dXMwoVY1oddIjm1oVklX2Nv21cHGjrf8dniMVNe9+sgi7sVfxQFHPpl5B7FlwpuTCZuUsCtH19QR7da5QKDKmGCKCJeDJ8AQSGUJJQUEgkjBoiFdYLKeU',
                'eCwJ5F8IzrbIgLO/IDPkf2QTRjXLJ8yLNTGeY9d0Zkvax+k8WgDn5FxvQb7FAwbfDo3PwN8Jxl8K3NaMRLHT1EyfUbmAnKOX4+kzweAwCMIcOF/icDCv8Ezp47BoMkbYextksDl90lzO5CzjOQLPNAwJaOyE8QtaJAkdy0Q5F',
                'hJ/Z2JOhbm5cwDz8Hd+r3889MnpJz589OKt3/+erEVJ8kKifPwY1XU2r+dpkqIxlza3YVqUvolwns6gTjM95nrpAkYzA0jo+Hm8og9+Eu8x8OGycHQ2X2EQW3fQXtxR1TgvwW7fienFRF3C3VzqEuJ5Kit1Am7mCVgsRTMXkZ',
                '7noNQ9AtchC8yEwTBPN04t7MgLWBfttMM4i5hsR/THpbC4MWM4bsSE41WIUeyE+U65mtkKhM5Q/jmbgFU5ngViK0z2zEkI3LxOZZG7cJkibojgFBXiKVhqGqM93NYyS9nEOQ2Rhj2L7cwzjAd9MmEcrYDGINDk7tIwiRkMh87',
                'we70yhTNHKhh9s4GZp5tP03m8nTrY3FW7AHNL3zIP9UNzrI/Nfr0fGAnKR0Wmnjl5ulazoGvitFWAGGaaoaYa7R4tTKmwbzAJxnG0DZ1qd3oltV6Z01DvlXNSTFTG6IVb+m6oStweidNm240Yj0k/BKN6x1VZlGUUyl/xE7Kl',
                'zFx8spCCU5RrsbyrQKJRSmM5MExjDU4zTouOX/fKWWdbKxdvkhV0HsunlL1ufqS6KG01DmCHFTBj4O5KzERQ3hpJW8bcNU9vPXS0zcwAaR/xRGOtYCGT2MFSdFZFbTEay7CyGnoLJ4U2Lvv9QdXM6U5W9Ctfit2dLZem3pkjT',
                '55tF/GSnbQdJ5b9EDot0ZE817N2ZqRZ49lkVdd1vzBa04xTPGoG19y4H4/jebymaawAXFjjHJpcFjRDS8wgu9jJtmSKz/H4WL43S2JcxJScNbCvgFkjc8LC7XFeQj98/H6BcDWRPK8hE6O+NT7nuhmkBORft6CSv6n5n/hP+m',
                '7/za6/Ob/7f6VKgBQfMWNBwoqMgoqGRwy8xCu8xht8hI/xCT7FZ/gcX+BLfIPv8D1+wI/4CT/jF/yG3/En/sBf+Hvd/8Mvj0/UN2ZI1HlAor5JwoyUsEqux217dE1rMSaqvjVMHRbP9XdnrHdSbWloSmi9RK61dfEo5t7Qu2J',
                'ZWfGIa+Ila3tja2swVhYuTmu7a2U4sWOkpS4XNDf4cQDdiLlkjoKeS1m+HnfZnSk8M7Zl3kG4FU9gt9S4ragOgc8xXDqsp0BQCmNJ4q0ZFtL74dYW4HplVgZCXui0454jAWFLmk8muFfB0xKwW9wjtSG2NFPTSDjZFbvktDhN',
                'DsXhYH8YHLuQg7SlY562WAYsVKjlRLW0YMsIsyrRLC9QF9qQecCAvQ5xE0VC5IIN6m52lDY8y0eaDD3kDEqKCTe53e6F0ainiK59inKjPc1vgLZLoazA0zwZ3xl0EKAb3yTBjBsACAwgKqOhxtXkLHH0XADKKjv6k4+JVGe0M',
                'Ye9D0uyK4VN3JfudEZdR7iQMdOTY+IIKmeel4oLLxKIS5hE9BSbRa/Sk0B79WgSqgDhv5Eh7aXzteE/Y4BkOn8uQAxQgrqxmU9U3Aa5u4wBUA7w/gnw/gL6ygnAAzAM0PUT0IWW6kHo/MLKH8yquFZ1IPfZI69nbH246uaetM',
                'wiAiDzinrnDHdHPduT9Y7mrnqGD9b3tPUmz671VyV7OVubUXFbesLwEaBrJQxljl9Xlnru+sUby0Iart3fVn96EJ+P+/tTAGadrzqdDTTc6HBl2e1SMVbQLVSAarsUWhj+T83jMGY6AOLES2CTaLgRkiRL0aRZi1Zt2k3WoVO',
                'XKey69XBwmsrFrdc0080w0yyzNQBI/uVeugyZsmTLkStPvgKFihQrUarMOOUqVKpSrUatOuM1ACKfvWIceC/2BJN99JMRu9858pJ7anXqRdPo3V9PkReNnyhBKZJOr9Ib+lBA/OIAWt7JUfsb8B8msELioWoVGhKVHYGZ+UqV',
                'aJCPOMcvDADOpz/+IeSKm8emAnAR5YKCrJi8J5u45JxIhdPta+cAAKE4QCWXJj3c7Jr0nnTKsfehtJ4BiAq9XCdVbYipZGeDcf9cu0TN4gBpdIhMDt2cwWyfpeT0bzuA0937Z2nTMncWp14VOlhuOAF5JApBslPlftM7mdUjJ',
                '/WIccSl1SfX5waAeDHiHjho8AyjqHqdT/VoYmf+yKZtMVpPZleFBYMo0mYyEZVZsGGW6izyae+Oq8qCTEtRaacqsvy07QlaJn2tjOtU+G03TYte9aLjUBLzE27+VAOSk/j+6dzc789uzexmMXvjh7+m8/947QcV4F4fNw=='
            ) -Join '' # Data
        } # SiiDecryptSharp
    } # [Hashtable]$T__EmbeddedAssemblies

    Import-DotNetTypes $T__AssemblyList $T__TypeDef
    Import-EmbeddedLibraries $T__EmbeddedAssemblies
    #endregion

    #region Global Assignments
    Write-Host -ForegroundColor Green "$($T__Tab * 5)$($T__StepTimer.ElapsedMilliseconds)ms`n"
    $T__StepTimer.Restart()

    Write-Host "`n$($T__Tab * 3)Initializing"
    Write-Host -NoNewline "$($T__Tab * 5)Scope constraints... "

    Protect-Variables
    Write-Host -ForegroundColor Green "OK - $($T__StepTimer.ElapsedMilliseconds)ms"
    $T__StepTimer.Restart()

    Write-Host -NoNewline "$($T__Tab * 5)Global values...     "

    [IO.FileInfo]$Global:ScriptPath = $PSCommandPath
    [String]$Global:UiLine          = [Char]0x2500
    [String]$Global:UiTab           = ' ' * 4
    [UInt16]$Global:MinWndWidth     = 125
    [UInt16]$Global:MinWndHeight    = 60
    [Bool]$Global:OfflineMode       = $False
    [Bool]$Global:ClampAvailable    = 'Clamp' -In [String[]][Math].GetMethods().Name
    [Hashtable]$Global:Ri_RenGlobal = @{Force = $True; EA = 0}
    
    [Collections.Generic.List[String]]$Global:StoredData = Get-PersistentStorage

    [Hashtable]$Global:DataIndices = @{
        # ScriptVersion  = 0  <-- Script version is ALWAYS the first embedded value (hardcoded)
        ActiveProfile    = [Hashtable]@{Index = 1;  BaseType = [String]; Type = [String]}
        StartGame        = [Hashtable]@{Index = 2;  BaseType = [Int];    Type = [Bool]}
        ValidateInstall  = [Hashtable]@{Index = 3;  BaseType = [Int];    Type = [Bool]}
        DdSel            = [Hashtable]@{Index = 4;  BaseType = [Int];    Type = [DeleteDisabledOptions]}
        NoProfileConfig  = [Hashtable]@{Index = 5;  BaseType = [Int];    Type = [Bool]}
        LoadOrder        = [Hashtable]@{Index = 6;  BaseType = [String]; Type = [String]}
        X_UNUSED         = [Hashtable]@{Index = 7;  BaseType = [Int];    Type = [Bool]} #TODO: StartSaveEditor, [String]
        RepositoryUrl    = [Hashtable]@{Index = 8;  BaseType = [String]; Type = [String]}
        OfflineData      = [Hashtable]@{Index = 9;  BaseType = [String]; Type = [String]}
        LogRetentionDays = [Hashtable]@{Index = 10; BaseType = [Int];    Type = [SByte]}
        IsExperimental   = [Hashtable]@{Index = 11; BaseType = [Int];    Type = [Int]}
        TargetGame       = [Hashtable]@{Index = 12; BaseType = [String]; Type = [String]}
        ProfileBackups   = [Hashtable]@{Index = 13; BaseType = [Int];    Type = [Bool]}
        LogRetention     = [Hashtable]@{Index = 14; BaseType = [Int];    Type = [Bool]}
        ActiveAtsProfile = [Hashtable]@{Index = 15; BaseType = [String]; Type = [String]}
        DrawFrequency    = [Hashtable]@{Index = 16; BaseType = [Int];    Type = [Int]}
        ValidateMods     = [Hashtable]@{Index = 17; BaseType = [Int];    Type = [Bool]}
    }
    [Hashtable]$Global:AllGameInfo = @{
        Ets2 = [Hashtable]@{
            AppId   = 227300
            Name    = 'Euro Truck Simulator 2'
            Short   = 'ETS2'
            Process = 'eurotrucks2'
        }
        Ats = [Hashtable]@{
            AppId   = 270880
            Name    = 'American Truck Simulator'
            Short   = 'ATS'
            Process = 'amtrucks'
        }
    }

    [Security.Cryptography.SHA1CryptoServiceProvider]$Global:CryptoProvider = [Security.Cryptography.SHA1CryptoServiceProvider]::New()

    If ($IsWindows) {[__ComObject]$Global:wScriptShell = New-Object -Com wScript.Shell}
    Else {
        # Remember the terminal's X11 window so Set-ForegroundWindow can bring it back to the front (optional, requires xdotool or wmctrl)
        [String]$Global:TerminalWindowId = $Env:WINDOWID
        If (!$Global:TerminalWindowId -And $Env:DISPLAY -And (Get-Command xdotool -CommandType Application -ErrorAction SilentlyContinue)) {
            Try   {$Global:TerminalWindowId = (& xdotool getactivewindow 2>$Null) -Join ''}
            Catch {Write-Log WARN "Failed to query the active window: $($_.Exception.Message)"}
        }
    }

    # .NET Core has no System.Data.Entity.Design - fall back to the built-in basic English pluralizer
    Try   {$Global:PluralizerService = [Data.Entity.Design.PluralizationServices.PluralizationService]::CreateService($Global:CurrentCulture)}
    Catch {
        Write-Log INFO "System pluralization service unavailable ($($_.Exception.Message)). Using the built-in pluralizer."
        $Global:PluralizerService = [BasicPluralizer]::New()
    }
    
    [Hashtable]$Global:TitleSpecifics           = $Global:AllGameInfo[$T__Game]
    [UInt32]$Global:GameAppId                   = $Global:TitleSpecifics.AppId
    [String]$Global:GameName                    = $Global:TitleSpecifics.Name
    [String]$Global:GameNameShort               = $Global:TitleSpecifics.Short
    [String]$Global:GameProcess                 = $Global:TitleSpecifics.Process
    [IO.DirectoryInfo]$Global:GameRootDirectory = Get-GameUserDirectory $Global:GameName $Global:GameAppId
    [IO.FileInfo]$Global:GameLogPath            = "$Global:GameRootDirectory/game.log.txt"
    [IO.FileInfo]$Global:GameConfigPath         = "$Global:GameRootDirectory/config.cfg"
    [IO.DirectoryInfo]$Global:GameModDirectory  = "$Global:GameRootDirectory/mod"
    
    [IO.Directory]::SetCurrentDirectory((Set-Location $Global:GameModDirectory -PassThru))

    [Bool]$Global:NoUpdate   = $False
    [Bool]$Global:UpdateAll  = $False
    [Bool]$Global:MenuToggle = $False

    [UInt16]$MaxPreviewLength = 50
    #endregion

    #region Steam Data
    Write-Host -ForegroundColor Green "OK - $($T__StepTimer.ElapsedMilliseconds)ms"
    $T__StepTimer.Restart()

    Write-Host "$($T__Tab * 5)Steam data:"

    [IO.DirectoryInfo]$Global:SteamRoot = Get-SteamRootDirectory
    Write-Ansi "$($T__Tab * 6)Steam root:          <green>$Global:SteamRoot <R>"

    [UInt64]$Global:SteamId, [String]$Global:SteamUser, [String]$Global:SteamAlias = Get-SteamUserId -IncludeName -IncludeAlias
    Write-Ansi "$($T__Tab * 6)Steam user ID:       <green>$Global:SteamAlias ($Global:SteamId)<R>"

    [String]$Global:GameLaunchOptions = Get-SteamLaunchOptions -Raw
    Write-Ansi "$($T__Tab * 6)Game launch options: <green>$($Global:GameLaunchOptions.Substring(0, [Math]::Min($MaxPreviewLength, $Global:GameLaunchOptions.Length)) + '[...]') <R>"

    [IO.DirectoryInfo]$Global:GameInstallDirectory, [IO.DirectoryInfo]$Global:WorkshopDirectory = Get-GameDirectory -Both
    Write-Ansi "$($T__Tab * 6)Game install folder: <green>$Global:GameInstallDirectory <R>"
    Write-Ansi "$($T__Tab * 6)Workshop folder:     <green>$Global:WorkshopDirectory <R>"

    [Void]$Global:GameInstallDirectory # TODO: Remove this voided reference when $Global:GameInstallDirectory is referenced properly elsewhere

    [IO.DirectoryInfo]$Global:GameCloudRootDirectory = Get-SteamRemoteDirectory
    Write-Ansi "$($T__Tab * 6)Cloud root folder:   <green>$Global:GameCloudRootDirectory <R>"

    Write-Ansi "$($T__Tab * 6)<green>Done - $($T__StepTimer.ElapsedMilliseconds)ms <R>"
    $T__StepTimer.Restart()
    #endregion

    #region Persistent Data

    Write-Host "$($T__Tab * 5)Persistent data:"
    [Hashtable]$T__PersistentData = Read-AllEmbeddedValues -IncludeVersionIndex

    ForEach ($T__Key in $Global:DataIndices.Keys) {
        Write-Host -NoNewline "$($T__Tab * 6)$($T__Key.PadRight(20)): "
        [String]$T__Var          = "$T__Key"
        [PSVariable]$T__SetValue = Set-Variable $T__Var ($T__PersistentData.$T__Key -As $Global:DataIndices.$T__Key.Type) -Force -PassThru -Scope Global
        
        Write-Host -ForegroundColor Green (([String]$T__SetValue.Value).Substring(0, [Math]::Min($MaxPreviewLength, ([String]$T__SetValue.Value).Length)) + '[...]')
    }

    Write-EmbeddedValue $Global:DataIndices.TargetGame.Index $Global:TargetGame
    #endregion

    #region Log Retention

    If ($Global:LogRetention) {
        Write-Host -NoNewline "$($T__Tab * 5)Purging logs...      "
        [UInt16]$T__RemovedLogs = Remove-ExpiredLogs
        Write-Host -ForegroundColor Green "OK - $($T__StepTimer.ElapsedMilliseconds)ms - $T__RemovedLogs"
        $T__StepTimer.Restart()
    }
    #endregion

    [UInt32]$Global:Revision          = Limit-Range $Global:IsExperimental 0 ([UInt32]::MaxValue)
    [Bool]$Global:IsExperimental      = $Global:IsExperimental -ge 1
    [Hashtable]$Global:TitleSpecifics = $Global:AllGameInfo.$Global:TargetGame
    [UInt32]$Global:GameAppId         = $Global:TitleSpecifics.AppId
    [String]$Global:GameName          = $Global:TitleSpecifics.Name
    [String]$Global:GameNameShort     = $Global:TitleSpecifics.Short
    [String]$Global:GameProcess       = $Global:TitleSpecifics.Process

    Write-Host -ForegroundColor Green "$($T__Tab * 6)$($T__StepTimer.ElapsedMilliseconds)ms"
    $T__StepTimer.Restart()

    #region PSHost Setup
    Write-Host -NoNewline "`n$($T__Tab * 5)Console and Environment... "

    If (!(Test-PSHostCompatibility)) {Wait-WriteAndExit (" Startup aborted - Incompatible console host.`n Current host '" + $Host.Name + "' does not support required functionality.")}

    [Console]::CursorVisible     = $False
    [Console]::Title             = "TruckSim External Mod Manager v$Global:ScriptVersion"
    [UInt16]$WndX, [UInt16]$WndY = [Console]::WindowWidth, [Console]::WindowHeight
    [UInt16]$Global:WndWidth     = ($WndX, $Global:MinWndWidth)[$WndX -lt $Global:MinWndWidth]
    [UInt16]$Global:WndHeight    = ($WndY, $Global:MinWndHeight)[$WndY -lt $Global:MinWndHeight]

    If ($IsWindows) {[Console]::SetWindowSize($Global:WndWidth, $Global:WndHeight)}
    Else {
        # The .NET API cannot resize terminal windows on Linux. Request it with the xterm window manipulation sequence, which terminals that do not support it ignore.
        [Console]::Write("`e[8;$Global:WndHeight;$($Global:WndWidth)t")
        Start-Sleep -Milliseconds 250

        If ([Console]::WindowWidth -lt $Global:MinWndWidth -Or [Console]::WindowHeight -lt $Global:MinWndHeight) {
            Write-Log WARN "Terminal size is $([Console]::WindowWidth)x$([Console]::WindowHeight). A size of at least $($Global:MinWndWidth)x$($Global:MinWndHeight) is recommended to prevent layout problems."
            Write-Host -ForegroundColor Yellow "`n$($T__Tab * 5)Terminal is $([Console]::WindowWidth)x$([Console]::WindowHeight) - resize to at least $($Global:MinWndWidth)x$($Global:MinWndHeight) to avoid layout problems."
        }
    }
    
    If (!$Global:GameModDirectory.Exists) {Wait-WriteAndExit " Startup aborted - Cannot locate the $Global:GameNameShort mod directory:`n     '$Global:GameModDirectory' `n Verify that $Global:GameName is correctly installed and try again."}
    If ($PSScriptRoot -ne $Global:GameModDirectory.FullName) {
        If (!(Move-SelfToModDirectory)) {Wait-WriteAndExit "Startup aborted - Invalid script location.`n Unable to fix automatically.`n '$Global:ScriptPath' must be manually placed in '$Global:GameModDirectory' to run."}
        Else                            {Exit}
    }
    
    Write-Host -ForegroundColor Green "OK - $($T__StepTimer.ElapsedMilliseconds)ms"
    $T__StepTimer.Restart()
    #endregion

    #region Repo & Game Data
    Write-Host -NoNewline "$($T__Tab * 5)Repo and Game Data...      "
    If ([String]::IsNullOrWhiteSpace($Global:RepositoryUrl) -Or $Global:RepositoryUrl -eq 'http://your.domain/repo') {
        Write-Log WARN 'No repository URL specified.'
       
        $T__LoadTimer.Stop()

        [String]$Global:RepositoryUrl, [PSCustomObject]$Global:RepositoryInfo, [String]$T__CacheState = Set-RepositoryUrl

        If ($T__CacheState -ne 'OK') {
            Write-Log WARN "Failed to update offline repository information: $T__CacheState"
            $Global:OfflineMode = $True
            $Global:NoUpdate    = $True

            Switch (ConvertFrom-Json -InputObject $Global:OfflineData) {
                {[String]::IsNullOrWhiteSpace($_)} {
                    Write-Log ERROR 'No offline data available. Terminating session.'
                    Wait-WriteAndExit ' Unable to retrieve repository information. No offline data available.'
                }
                Default {[PSCustomObject]$Global:RepositoryInfo = $_; Break}
            }
            Write-Host -ForegroundColor Yellow ' Unable to retrieve repository information. Using cached data. Some features may be limited or unavailable.'
            [Void](Read-KeyPress)
        }
        $T__LoadTimer.Start()
    }
    Else {
        Try {
            [PSCustomObject]$Global:RepositoryInfo = Get-RepositoryInfo
            Try {
                Switch (ConvertTo-Json -InputObject $Global:RepositoryInfo -Compress) {
                    {[String]::IsNullOrWhiteSpace($_)} {Throw 'No repository data.'}
                    Default                            {[String]$Global:OfflineData = $_; Break}
                }
                Write-EmbeddedValue $Global:DataIndices.OfflineData.Index $Global:OfflineData
                Write-Log INFO "Updated offline repository information: $Global:OfflineData"
            }
            Catch {Write-Log WARN "Failed to update offline repository information:`n$($_.Exception.Message)"; Throw $_}
        }
        Catch {
            $Global:OfflineMode = $True
            $Global:NoUpdate    = $True
            Switch (ConvertFrom-Json -InputObject $Global:OfflineData) {
                {[String]::IsNullOrWhiteSpace($_)} {
                    Write-Log ERROR 'No offline data available. Terminating session.'
                    Wait-WriteAndExit ' Unable to retrieve repository information. No offline data available.'
                }
                Default {[PSCustomObject]$Global:RepositoryInfo = $_; Break}
            }
            Write-Host -ForegroundColor Yellow ' Unable to retrieve repository information. Using cached data. Some features may be limited or unavailable.'
            [Void](Read-KeyPress)
        }
    }

    [IO.FileInfo]$Global:TempProfileUnit = "$Global:LocalData/profile.sii"
    [Bool]$Global:DeleteDisabled         = [Int]$Global:DdSel -ne 0
    [String[]]$Global:AllLoadOrders      = Get-LoadOrderList
    [Hashtable]$Global:GameConfigData    = Get-GameConfig
    [Version]$Global:GameVersion         = $Global:GameConfigData.g_game_version

    # TODO: Add automatic selection of version-specific load orders (In-progress)
    [String]$T__VersionLoadOrder = @($Global:GameVersion.Major, $Global:GameVersion.Minor) -Join '.'
    [Void]$T__VersionLoadOrder # Temporary
    
    If ([IO.Path]::GetExtension($Global:LoadOrder) -ne '.order' -And $Global:LoadOrder -NotIn $Global:AllLoadOrders -And !$Global:OfflineMode) {
        Write-Log WARN "The active load order '$Global:LoadOrder' is not present in the repository. Applying fallback load order."
        $Global:LoadOrder = Set-ActiveLoadOrder $Global:RepositoryInfo.$Global:GameNameShort.DefaultOrder
    }

    [Bool]$Global:ScriptRestart       = ($Global:ScriptRestart, $False)[$Null -eq $Global:ScriptRestart]
    [ScriptBlock]$Global:Exec_Restart = {If ($Global:ScriptRestart -eq $True) {Unprotect-Variables; Remove-Variable ScriptRestart -Scope Global -EA 0; Return ''}}

    Write-Host -ForegroundColor Green "OK - $($T__StepTimer.ElapsedMilliseconds)ms"
    $T__StepTimer.Restart()
    #endregion

    #region Script Information
    Write-Host -NoNewline "$($T__Tab * 5)Script Information...      "
    [Hashtable]$Global:ScriptDetails = @{
        Author      = 'RainBawZ'
        Copyright   = [Char]0x00A9 + [DateTime]::Now.ToString('yyyy')
        Title       = ($Null, '[Experimental] ')[$Global:IsExperimental] + "TruckSim External Mod Manager"
        ShortTitle  = 'TSExtModMan'
        Version     = "$Global:ScriptVersion" + ($Null, " (EXPERIMENTAL - Rev. $Global:Revision)")[$Global:IsExperimental]
        VersionDate = '2026.12.08'
        GitHub      = 'https://github.com/RainBawZ/ETS2ExternalModManager/'
        Contact     = 'Discord - @realtam'
    }
    $Global:ScriptDetails['GitHubFile']  = $Global:ScriptDetails.GitHub + 'blob/main/Client/' + ($Null, 'Experimental/')[$Global:IsExperimental] + "$($Global:ScriptDetails.ShortTitle).ps1"
    [String[]]$Global:RevisionNotes = @()
    [String[]]$Global:UpdateNotes = @(
       # '- TODO: First-time Game profile selection is now automatic. Selects the most recently modified profile.'
        '- Added experimental Linux support.',
        '- Fixed crash when importing embedded Base64 assemblies.',
        '- Fixed self-update functionality.',
        '- Fixed bug causing script version to not load.',
        '- Fixed text padding issue in loading screen.',
        '- Improved UI box drawing.',
        '- Improved repository URL validation.'
    )
    [String[]]$Global:KnownIssues = @(
        '- Script restarts instead of exiting after completion if the active profile was changed earlier in the session.',
        '- Automatic moving of the script if misplaced does not work.'
    )

    $T__StepTimer.Stop()
    Write-Host -ForegroundColor Green "OK - $($T__StepTimer.ElapsedMilliseconds) ms"
    #endregion
    
    #region Cleanup
    $T__LoadTimer.Stop()
    [UInt16]$T__TotalLoadTime = $T__LoadTimer.Elapsed.TotalSeconds

    Write-Host -ForegroundColor Green "`n$($T__Tab * 4)Loading complete. ($T__TotalLoadTime sec.)"
    Write-Log INFO "Loading complete. Load time: $T__TotalLoadTime sec."

    [Void](Read-KeyPress "`n$($T__Tab * 4)Continuing in <n> seconds. Press any key to skip..." -TimerAt '<n>' -Timeout 3 -Clear)

    Get-Variable "T__*" -EA 0 | Remove-Variable -Force -EA 0
    #endregion

    #region Active Profile Info
    [String]$Global:ActiveProfile     = Get-ActiveProfile
    [String]$Global:ActiveProfileName = Convert-ProfileFolderName

    If ($Global:ActiveProfile.StartsWith('CLOUD:')) {[IO.DirectoryInfo]$Global:ProfilePath = "$Global:GameCloudRootDirectory/profiles/$($Global:ActiveProfile.Substring(6))"}
    Else                                            {[IO.DirectoryInfo]$Global:ProfilePath = "$Global:GameRootDirectory/profiles/$Global:ActiveProfile"}
    
    [IO.FileInfo]$Global:ProfileUnit = "$Global:ProfilePath/profile.sii"

    Update-ProtectedVars

    . $Global:Exec_Restart
    #endregion

    #region Self Update
    If (!$Updated) {
        [Byte]$Padding = 15

        Clear-Host
        Write-Host " Checking $($Global:ScriptDetails.ShortVersion) version...`n"
        Write-Host (' ' + 'Installed'.PadRight($Padding) + 'Current'.PadRight($Padding) + 'Status')
        Write-Host ($Global:UiLine * [Console]::BufferWidth)
        Write-Host -NoNewline (' ' + "$Global:ScriptVersion".PadRight($Padding))

        Write-Log INFO 'SelfUpdater | Checking repository for repo-script updates.'

        Try {
            If ($Global:IsExperimental) {Throw 'Aborted. Current version is experimental.'}

            Write-Log INFO 'SelfUpdater | Fetching online repo-script content from repository as ByteStream.'
            [Byte[]]$UpdateBytes = (Get-ModRepoFile $Global:RepositoryInfo.Script -UseIwr).Content

            Write-Log INFO 'SelfUpdater | Converting repo-script ByteStream content to UTF-8 line array.'
            [String[]]$UpdateContent = Get-FileContent -FromBytes $UpdateBytes

            Write-Log INFO 'SelfUpdater | Parsing repo-script version data.'
            [String]$UpdateVersion = Switch (Read-EmbeddedValue 0 $UpdateContent) {Default {('0.0.0.0', $_)[[Bool]($_ -As [Version])]}}
            If ([Version]$UpdateVersion -gt $Global:ScriptVersion) {
                Write-Log INFO "SelfUpdater | repo-script version '$UpdateVersion' - Update available."

                Write-Log INFO 'SelfUpdater | Transferring embedded preference data to repo-script data indices.'
                ForEach ($Key in $Global:DataIndices.Keys) {
                    [String]$Value         = Get-Variable "$Key" -ValueOnly -Scope Global
                    [UInt32]$Index         = $Global:DataIndices.$Key.Index

                    [Reflection.TypeInfo]$Type     = $Global:DataIndices.$Key.Type
                    [Reflection.TypeInfo]$BaseType = $Global:DataIndices.$Key.BaseType

                    $UpdateContent[$Index] = New-EmbeddedValue $UpdateContent[$Index] $Value $Type $BaseType
                }
                $UpdateContent[0] = New-EmbeddedValue $UpdateContent[0] $UpdateVersion [String] [String]
                Write-Log INFO 'SelfUpdater | Successfully transferred preference data to repo-script data indices.'

                [ConsoleColor]$VersionColor, [String]$VersionText, [String]$ReturnValue = (([ConsoleColor]::Green, $UpdateVersion, 'Updated'), ([ConsoleColor]::Red, 'Parsing error', 'Repaired'))[$UpdateVersion -eq '0.0']

                Write-Host -NoNewline -ForegroundColor $VersionColor $VersionText.PadRight($Padding)
                
                Write-Log INFO 'SelfUpdater | Writing repo-script content to current script file.'
                Set-Utf8Content $Global:ScriptPath $UpdateContent -NoNewline

                Write-Log INFO "SelfUpdater | Restarting to apply version '$UpdateVersion'."

                Unprotect-Variables

                Return $ReturnValue
            }
            Else {
                Write-Log INFO "SelfUpdater | repo-script version '$UpdateVersion' - Up to date."
                Write-Host -NoNewline $UpdateVersion.PadRight($Padding)
                Write-Host -ForegroundColor Green 'Up to date'
            }
            Write-Host "`n"
        }
        Catch {
            If ($_.Exception.Message -Like "*is experimental*") {
                Write-Log INFO "SelfUpdater | $($_.Exception.Message)"
                Write-Host -NoNewline -ForegroundColor Yellow '---'.PadRight($Padding)
                Switch (' ' * [Console]::CursorLeft) {Default {
                    Write-Host -ForegroundColor Yellow 'Automatic updates disabled for experimental versions.'
                    Write-Host -ForegroundColor Yellow ($_ + 'Get the latest version from GitHub:')
                    Write-Host -ForegroundColor DarkCyan ($_ + $Global:ScriptDetails.GitHubFile)
                }}

                Write-Host ($Global:UiLine * [Console]::BufferWidth)

                Write-Log INFO 'SelfUpdater | Displaying experimental version information.'

                Write-Host -NoNewline -ForegroundColor Green "`n $($Global:ScriptDetails['Version'])"
                Write-Host -NoNewline ' ::: '
                Write-Host -NoNewline -ForegroundColor Green "What's new:`n"
                If ($Global:RevisionNotes) {
                    Write-Host -NoNewline -ForegroundColor Cyan " This revision:`n   "
                    Write-Host (($Global:RevisionNotes -Join "`n   ") + "`n")
                }
                Write-Host -NoNewline -ForegroundColor Cyan " This version:`n   "
                Write-Host (($Global:UpdateNotes -Join "`n   ") + "`n")
                If ($Global:KnownIssues) {
                    Write-Host -NoNewline -ForegroundColor Yellow " Known issues:`n   "
                    Write-Host (($Global:KnownIssues -Join "`n   ") + "`n")
                }
                [Void](Read-KeyPress ' Press any key to continue.' -Clear)
                Clear-Host
            }
            Else {
                Write-Log ERROR "SelfUpdater | $($_.Exception.Message)"
                Write-Host -ForegroundColor Red (Format-AndExportErrorData $_)
                Write-Host "`n"
                [Void](Read-KeyPress ' Press any key to continue.' -Clear)
                Clear-Host
            }
        }
    }
    ElseIf ($Updated -ne 'Restart') {
        Write-Host ($Global:UiLine * [Console]::BufferWidth)
        Write-Log INFO 'SelfUpdater | Update complete. Displaying update information.'
        Write-Host -ForegroundColor Green $Updated
        Write-Host ("`n What's new:`n   " + ($Global:UpdateNotes -Join "`n   ") + "`n")
        If ($Global:KnownIssues) {Write-Host (" Known issues:`n   " + ($Global:KnownIssues -Join "`n   ") + "`n")}
        [Void](Read-KeyPress ' Press any key to continue.' -Clear)
        Clear-Host
    }

    Remove-UnprotectedVars
    #endregion

    #region Main Menus
    If ($Updated -ne 'Restart') {
        Show-LandingScreen
        Clear-HostFancy 19 0 10
    }
    Else {Remove-Variable Updated -EA 0}
    [Bool]$Save = $False
    While ($True) {If ((Invoke-Expression (Invoke-Menu -Saved:$Save)) -eq 'Menu') {Return 'Restart'}}

    Remove-Variable Save -EA 0
    #endregion

    #region ModUpdate Init
    [Hashtable]$UiBox = @{
        # Box drawing characters for UI elements. Ranges: 0x2500 > 0x256C and 0x2573 > 0x257F
        LightH          = [Char]0x2500; HeavyH          = [Char]0x2501; LightV          = [Char]0x2502; HeavyV          = [Char]0x2503
        Light3DashH     = [Char]0x2504; Heavy3DashH     = [Char]0x2505; Light3DashV     = [Char]0x2506; Heavy3DashV     = [Char]0x2507
        Light4DashH     = [Char]0x2508; Heavy4DashH     = [Char]0x2509; Light4DashV     = [Char]0x250A; Heavy4DashV     = [Char]0x250B
        LightD_R        = [Char]0x250C; LightD_HeavyR   = [Char]0x250D; HeavyD_LightR   = [Char]0x250E; HeavyD_R        = [Char]0x250F
        LightD_L        = [Char]0x2510; LightD_HeavyL   = [Char]0x2511; HeavyD_LightL   = [Char]0x2512; HeavyD_L        = [Char]0x2513
        LightU_R        = [Char]0x2514; LightU_HeavyR   = [Char]0x2515; HeavyU_LightR   = [Char]0x2516; HeavyU_R        = [Char]0x2517
        LightU_L        = [Char]0x2518; LightU_HeavyL   = [Char]0x2519; HeavyU_LightL   = [Char]0x251A; HeavyU_L        = [Char]0x251B
        LightV_R        = [Char]0x251C; LightV_HeavyR   = [Char]0x251D; HeavyU_LightRD  = [Char]0x251E; HeavyD_LightRU  = [Char]0x251F
        HeavyV_LightR   = [Char]0x2520; LightD_HeavyRU  = [Char]0x2521; LightU_HeavyRD  = [Char]0x2522; HeavyV_R        = [Char]0x2523
        LightV_L        = [Char]0x2524; LightV_HeavyL   = [Char]0x2525; HeavyU_LightLD  = [Char]0x2526; HeavyD_LightLU  = [Char]0x2527
        HeavyV_LightL   = [Char]0x2528; LightD_HeavyLU  = [Char]0x2529; LightU_HeavyLD  = [Char]0x252A; HeavyV_L        = [Char]0x252B
        LightD_H        = [Char]0x252C; HeavyL_LightRD  = [Char]0x252D; HeavyR_LightLD  = [Char]0x252E; LightD_HeavyH   = [Char]0x252F
        HeavyD_LightH   = [Char]0x2530; LightR_HeavyLD  = [Char]0x2531; LightL_HeavyRD  = [Char]0x2532; HeavyD_H        = [Char]0x2533
        LightU_H        = [Char]0x2534; HeavyL_LightRU  = [Char]0x2535; HeavyR_LightLU  = [Char]0x2536; LightU_HeavyH   = [Char]0x2537
        HeavyU_LightH   = [Char]0x2538; LightR_HeavyLU  = [Char]0x2539; LightL_HeavyRU  = [Char]0x253A; HeavyU_H        = [Char]0x253B
        LightV_H        = [Char]0x253C; HeavyL_LightRV  = [Char]0x253D; HeavyR_LightLV  = [Char]0x253E; LightV_HeavyH   = [Char]0x253F
        HeavyU_LightDH  = [Char]0x2540; HeavyD_LightUH  = [Char]0x2541; HeavyV_LightH   = [Char]0x2542; HeavyLU_LightRD = [Char]0x2543
        HeavyRU_LightLD = [Char]0x2544; HeavyLD_LightRU = [Char]0x2545; HeavyRD_LightLU = [Char]0x2546; LightD_HeavyUH  = [Char]0x2547
        LightU_HeavyDH  = [Char]0x2548; LightR_HeavyLV  = [Char]0x2549; LightL_HeavyRV  = [Char]0x254A; HeavyV_H        = [Char]0x254B
        Light2DashH     = [Char]0x254C; Heavy2DashH     = [Char]0x254D; Light2DashV     = [Char]0x254E; Heavy2DashV     = [Char]0x254F
        DoubleH         = [Char]0x2550; DoubleV         = [Char]0x2551; SingleD_DoubleR = [Char]0x2552; DoubleD_SingleR = [Char]0x2553
        DoubleD_R       = [Char]0x2554; SingleD_DoubleL = [Char]0x2555; DoubleD_SingleL = [Char]0x2556; DoubleD_L       = [Char]0x2557
        SingleU_DoubleR = [Char]0x2558; DoubleU_SingleR = [Char]0x2559; DoubleU_R       = [Char]0x255A; SingleU_DoubleL = [Char]0x255B
        DoubleU_SingleL = [Char]0x255C; DoubleU_L       = [Char]0x255D; SingleV_DoubleR = [Char]0x255E; DoubleV_SingleR = [Char]0x255F
        DoubleV_R       = [Char]0x2560; SingleV_DoubleL = [Char]0x2561; DoubleV_SingleL = [Char]0x2562; DoubleV_L       = [Char]0x2563
        SingleD_DoubleH = [Char]0x2564; DoubleD_SingleH = [Char]0x2565; DoubleD_H       = [Char]0x2566; SingleU_DoubleH = [Char]0x2567
        DoubleU_SingleH = [Char]0x2568; DoubleU_H       = [Char]0x2569; SingleV_DoubleH = [Char]0x256A; DoubleV_SingleH = [Char]0x256B
        DoubleV_H       = [Char]0x256C; LightL          = [Char]0x2574; LightU          = [Char]0x2575; LightR          = [Char]0x2576
        LightD          = [Char]0x2577; HeavyL          = [Char]0x2578; HeavyU          = [Char]0x2579; HeavyR          = [Char]0x257A
        HeavyD          = [Char]0x257B; LightL_HeavyR   = [Char]0x257C; LightU_HeavyD   = [Char]0x257D; HeavyL_LightR   = [Char]0x257E
        HeavyU_LightD   = [Char]0x257F; LightDiagCross  = [Char]0x2573
    }
    # Convert all UiBox entries to strings to ensure consistent formatting
    ForEach ($Key in $UiBox.Clone().Keys) {$UiBox[$Key] = [String]$UiBox[$Key]}

    # Define trailing and leading double and light vertical line strings for UI formatting
    [String]$DoubleV_Trail = ' ' + $UiBox.DoubleV
    [String]$DoubleV_Lead  = $UiBox.DoubleV + ' '
    [String]$LightV_Lead   = $UiBox.LightV  + ' '

    Try {
        [Hashtable]$Global:LoadOrderData, [String]$Global:LoadOrderText = Get-LoadOrderData -Raw -Data
        [UInt16]$Global:ActiveModsCount  = (($Global:LoadOrderText -Split "`n", 2)[0] -Split ':', 2)[-1].Trim()
        [String[]]$Global:ActiveModFiles = $Global:LoadOrderData.GetEnumerator() | ForEach-Object {[IO.Path]::GetFileName($_.Value.SourcePath) | Where-Object {[IO.Path]::GetExtension($_) -eq '.scs'}}
        Update-ProtectedVars
        Write-Log INFO 'ModUpdateInit | Collected Load Order and active mod data. '
    }
    Catch [ApplicationException] {}

    [Byte]$ActiveDataPadding = ("Active $Global:GameNameShort profile: ", 'Active load order: ' | Sort-Object Length)[-1].Length
    [Byte]$UiLineWidth       = 100
    [String]$UiSeparator     = $Global:UiTab + $Global:UiLine * $UiLineWidth
    [String]$MenuHeadTxt     = "    $($Global:ScriptDetails.Title)   $($Global:ScriptDetails.Version)"
    $MenuHeadTxt             = $MenuHeadTxt + (' ' * ($UiSeparator.Length - $MenuHeadTxt.Length + 13))
    Clear-Host
    Write-Ansi " <Cyan><BBlu>$MenuHeadTxt" -Indent 1
    Write-Host ($Global:UiLine * [Console]::BufferWidth)

    Write-Log INFO 'ModUpdateInit | Preparing mod update routine.'

    [PSCustomObject]$Global:OnlineData = [PSCustomObject]::New()

    [Byte]$Failures             = 0
    [Byte]$Invalids             = 0
    [Byte]$Successes            = 0
    [Byte]$LongestName          = 5
    [Byte]$TotalMods            = 0
    [Byte]$ModCounter           = 0
    [Byte]$L_LongestVersion     = 11
    [Byte]$E_LongestVersion     = 9
    [Int64]$DownloadedData      = 0
    [String[]]$NewVersions      = @()
    [String[]]$PreviousProgress = @()
    [Hashtable]$LocalMods       = @{}

    Try {
        Write-Log INFO "ModUpdateInit | Fetching version data ('$($Global:RepositoryInfo.$Global:GameNameShort.VersionData)') from repository."
        $Global:OnlineData = (Get-ModRepoFile $Global:RepositoryInfo.$Global:GameNameShort.VersionData -UseIwr).Content | ConvertFrom-Json
        Write-Log INFO 'ModUpdateInit | Version data fetched successfully.'
    }
    Catch {Wait-WriteAndExit (" Unable to fetch version data from repository. Try again later.`n Reason: " + (Format-AndExportErrorData $_))}

    Update-ProtectedVars

    [String[]]$Names    = @()
    [String[]]$Versions = @('Installed')

    If ([IO.File]::Exists('versions.txt')) {
        Write-Log INFO 'ModUpdateInit | Parsing local version data from ''versions.txt'''
        [UInt64]$Line = 0
        
        ForEach ($LocalVersionData in Get-FileContent versions.txt) {
            $Line++

            [String]$Name, [Version]$Ver = ($LocalVersionData -Split '=', 3)[0..1]
            If (Test-ArrayNullOrEmpty ($Name, $Ver)) {
                Try   {Throw "versions.txt[$Line]: Invalid data"}
                Catch {[Void](Format-AndExportErrorData $_)}
                Continue
            }
            [IO.FileInfo]$FileName = "$Name.scs"
            [String]$VerStr        = $Ver.ToString()
            
            $LocalMods[$Name] = [Hashtable]@{
                FileName   = $FileName.FullName
                Version    = $Ver
                VersionStr = $VerStr
            }
            $Names    += $Name
            $Versions += "$Ver"
        }
        Write-Log INFO "ModUpdateInit | Local version data successfully parsed. Entries: $($LocalMods.Keys.Count)"
    }
    $TotalMods        = $Global:OnlineData.PSObject.Properties.Value.Count
    $LongestName      = ($Names + $Global:OnlineData.PSObject.Properties.Value.Name | Sort-Object Length)[-1].Length + 3
    $L_LongestVersion = [Math]::Max(3, ($Versions | Sort-Object Length)[-1].Length + 1)
    $E_LongestVersion = [Math]::Max('Current'.Length, ($Global:OnlineData.PSObject.Properties.Value.VersionStr | Sort-Object Length)[-1].Length + 1)
    
    [String]$Global:UiRowLine = $UiBox.DoubleV_SingleR + ($Global:UiLine * 7) + $UiBox.LightV_H + ($Global:UiLine * ($LongestName + 1)) + $UiBox.LightV_H + ($Global:UiLine * ($L_LongestVersion + 1)) + $UiBox.LightV_H + ($Global:UiLine * ($E_LongestVersion + 1)) + $UiBox.LightV_H + ($Global:UiLine * 50) + $UiBox.DoubleV_SingleL
    [String]$Global:UiRowTop  = $Global:UiRowLine.Replace($UiBox.LightV_H, $UiBox.SingleD_DoubleH).Replace($UiBox.DoubleV_SingleR, $UiBox.DoubleD_R).Replace($UiBox.DoubleV_SingleL, $UiBox.DoubleD_L).Replace($Global:UiLine, $UiBox.DoubleH)
    [String]$Global:UiRowEnd  = $Global:UiRowLine.Replace($UiBox.LightV_H, $UiBox.DoubleH).Replace($UiBox.DoubleV_SingleR, $UiBox.DoubleU_R).Replace($UiBox.DoubleV_SingleL, $UiBox.DoubleU_L).Replace($Global:UiLine, $UiBox.DoubleH)
    
    Write-Log INFO 'ModUpdateInit | Prepared text formatting data.'
    Write-Log INFO 'ModUpdateInit | Ready.'

    If ($Global:NoUpdate) {
        Write-Log INFO 'ModUpdateInit | No update requested.'

        Edit-ProfileLoadOrder

        Write-Host -ForegroundColor Green "`n Done`n"
        Write-Log INFO 'Session complete. Waiting for user input.'
        [Void](Read-KeyPress)

        Write-Log INFO 'Exiting session.'

        Unprotect-Variables
        Exit
    }

    If ($Global:ValidateInstall) {
        Open-External "steam://validate/$Global:GameAppId"
        Write-Log INFO 'ModUpdateInit | Started game file integrity check (Steam).'
        Write-Host ' Started Steam game file validation.'
        Start-Sleep 1
        Set-ForegroundWindow -Self
    }

    If ([IO.File]::Exists('progress.tmp')) {
        $PreviousProgress = Get-FileContent progress.tmp
        Remove-Item progress.tmp -Force

        Write-Log INFO 'ModUpdateInit | Previous session did not complete. Resuming previous session progress.'
    }

    Write-Ansi ("`n$Global:UiTab" + "Active $Global:GameNameShort profile: ".PadRight($ActiveDataPadding) + "<Green>$Global:ActiveProfileName<R>")    
    Write-Ansi ($Global:UiTab + 'Active load order: '.PadRight($ActiveDataPadding) + "<Green>$Global:LoadOrder<R>")
    Write-Host $Global:UIRowTop
    Write-Host ($DoubleV_Lead + 'No.'.PadRight(6) + $LightV_Lead + 'Mod'.PadRight($LongestName) + $LightV_Lead + 'Installed'.PadRight($L_LongestVersion) + $LightV_Lead + 'Current'.PadRight($E_LongestVersion) + $LightV_Lead + 'Status'.PadRight(48) + $DoubleV_Trail)
    Write-Host $Global:UIRowLine
    #endregion

    #region ModUpdate Routine
    Write-Log INFO 'ModUpdateInit | Starting mod update routine.'
    ForEach ($CurrentMod in $Global:OnlineData.PSObject.Properties.Value) {
        $ModCounter++
        
        $CurrentMod.Version      = [Version]$CurrentMod.Version
        [IO.FileInfo]$OldFile    = 'old_' + $CurrentMod.FileName
        [Hashtable]$LocalMod     = $LocalMods.($CurrentMod.Name)
        [ModRepairAction]$Repair = [ModRepairAction]::None # 0: None   1: Entry   2: File
        [String]$ModCountStr     = "$ModCounter".PadLeft(2) + "/$TotalMods"
        [String]$LogModName      = "Mod[{0}]('{1}')" -f $ModCounter, $CurrentMod.Name

        Write-Host -NoNewline ($DoubleV_Lead + $ModCountStr.PadRight(6) + $LightV_Lead + $CurrentMod.Title.PadRight($LongestName) + $LightV_Lead)

        [ModUpdateState]$Status = ([Bool]$LocalMod.Version, [IO.File]::Exists($CurrentMod.FileName) | Group-Object | Where-Object {$_.Name -eq 'True'}).Count
        Switch ($Status) {
            'Installing' {Write-Host -NoNewline '---'.PadRight($L_LongestVersion); Break}
            'Repairing'  {$Repair = ([ModRepairAction]::File, [ModRepairAction]::Entry)[![Bool]$LocalMod.Version]; Write-Host -NoNewline -ForegroundColor Red ('???', $LocalMod.VersionStr)[[Bool]$LocalMod.Version].PadRight($L_LongestVersion); Break}
            'Updating'   {Write-Host -NoNewline $LocalMod.VersionStr.PadRight($L_LongestVersion); Break}
            Default      {Write-Log WARN "$LogModName | Unexpected ModUpdateState '$_'."; Write-Host -NoNewline '???'.PadRight($L_LongestVersion); Break}
        }
        Write-Host -NoNewline $DoubleV_Lead
        
        Switch ($Repair) {
            'None'  {Write-Log INFO "$LogModName | No local problems detected."; Break}
            'Entry' {Write-Log WARN "$LogModName | Problem detected in local version data: No corresponding version data for existing file. Entry repair required."; Break}
            'File'  {Write-Log WARN "$LogModName | Problem detected in local mod storage: Version data references missing file. Redownload required."; Break}
            Default {Write-Log WARN "$LogModName | Unexpected ModRepairAction '$Repair'."; Break}
        }

        [ConsoleColor]$VersionColor = ([ConsoleColor]::Green, [ConsoleColor]::White)[($LocalMod.Version -ge $CurrentMod.Version)]
        Write-Host -NoNewline -ForegroundColor $VersionColor $CurrentMod.VersionStr.PadRight($E_LongestVersion)
        Write-Host -NoNewline $DoubleV_Lead

        If ($CurrentMod.Name -In $PreviousProgress) {
            Write-Log INFO "$LogModName | Skipped - Already processed."
            Write-Host -NoNewline -ForegroundColor Green 'Up to date'.PadRight(48)
            Write-Host $DoubleV_Trail

            $NewVersions += ($CurrentMod.Name, $CurrentMod.VersionStr) -Join '='

            Continue
        }

        [UInt16]$xPos        = [Console]::CursorLeft
        [Hashtable]$WhxSplat = @{
            X       = $xPos
            Color   = [ConsoleColor]::Green
            Newline = $False
        }

        If ($LocalMod.Version -ge $CurrentMod.Version -Or $Repair -eq 'File') {

            If ($CurrentMod.FileName -NotIn $Global:ActiveModFiles -And !$Global:UpdateAll) {
                If ($Repair -eq 'File')  {Write-Log WARN "$LogModName | Cannot perform repair - The file was skipped (not in load order)."}
                Else                     {Write-Log INFO "$LogModName | Skipped - Not in load order."}
                Write-Host -NoNewline -ForegroundColor DarkGray 'Skipped - Not in load order'.PadRight(48)
                Write-Host $DoubleV_Trail
    
                If (!$Global:DeleteDisabled) {$NewVersions += ($CurrentMod.Name, $CurrentMod.VersionStr) -Join '='}
    
                Continue
            }

            Write-Host -NoNewline ((("$([ModUpdateState]::Validating)...", "$Status...")[$Repair -ne 'None' -Or !$Global:ValidateMods]).PadRight(48) + $DoubleV_Trail)

            [Bool]$ModIntegrity = If ($Global:ValidateMods) {Write-Log INFO "$LogModName | Validating mod file."; Test-FileHash $CurrentMod.FileName $CurrentMod.Hash $CurrentMod.Size}
            Else                                            {Write-Log INFO "$LogModName | Skipping mod file validation - Mod file validation is disabled."; $True}

            If (!($ModIntegrity)) {
                If ($Repair -eq 'None') {
                    Write-Log WARN "$LogModName | Validation failed. Reinstalling."
                    [Console]::SetCursorPosition($xPos, [Console]::CursorTop)
                    Write-Host -NoNewline -ForegroundColor Red 'Validation failed.'.PadRight(48)
                    Write-Host -NoNewline $DoubleV_Trail
                    $Status = [ModUpdateState]::Reinstalling

                    Start-Sleep 1
                }
                Try   {$LocalMod['Version'] = [Version]'0.0'}
                Catch {[Hashtable]$LocalMod = @{Version = [Version]'0.0'}}
            }
            Else {
                [String]$ResultString = ('Up to date', 'Repaired')[$Repair -ne 'None']
                Write-Log INFO "$LogModName | $ResultString"
                [Console]::SetCursorPosition($xPos, [Console]::CursorTop)
                Write-Host -NoNewline -ForegroundColor Green $ResultString.PadRight(48)
                Write-Host $DoubleV_Trail

                $NewVersions += ($CurrentMod.Name, $CurrentMod.VersionStr) -Join '='

                If ([Bool]$Repair) {$Successes++}

                Continue
            }
        }
        If ($LocalMod.Version -lt $CurrentMod.Version -Or $Repair -eq 'Entry') {
            Try {
                [Console]::SetCursorPosition($xPos, [Console]::CursorTop)
                Write-Host -NoNewline ('Preparing...'.PadRight(48) + $DoubleV_Trail)

                [Bool]$ModIntegrity = If ($Global:ValidateMods) {Write-Log INFO "$LogModName | Validating mod file."; Test-FileHash $CurrentMod.FileName $CurrentMod.Hash $CurrentMod.Size}
                Else                                            {Write-Log INFO "$LogModName | Skipping mod file validation - Mod file validation disabled by user."; $True}

                If (!$ModIntegrity) {

                    If ($CurrentMod.FileName -NotIn $Global:ActiveModFiles -And !$Global:UpdateAll) {
                        If ($Repair -eq 'File')  {Write-Log WARN "$LogModName | Cannot perform repair - The file was skipped (not in load order)."}
                        Else                     {Write-Log INFO "$LogModName | Skipped - Not in load order."}
                        [Console]::SetCursorPosition($xPos, [Console]::CursorTop)
                        Write-Host -NoNewline -ForegroundColor DarkGray 'Skipped - Not in load order'.PadRight(48)
                        Write-Host $DoubleV_Trail
            
                        If (!$Global:DeleteDisabled) {$NewVersions += ($CurrentMod.Name, $CurrentMod.VersionStr) -Join '='}
            
                        Continue
                    }

                    If (!(Test-FreeDiskSpace $CurrentMod.Size)) {
                        Write-Log ERROR "$LogModName | Insufficient disk space to perform update. Requires $([Math]::Round($CurrentMod.Size / 1MB, 2)) MB."
                        Write-Host -NoNewline -ForegroundColor Red 'Failed - Insufficient disk space'.PadRight(48)
                        Write-Host $DoubleV_Trail

                        $Failures++
                        Continue
                    }
                    Else {Write-Log INFO "$LogModName | Disk space is sufficient. Continuing."}

                    If (Test-ModActive $CurrentMod.Name) {
                        Write-Log ERROR "$LogModName | Cannot update while the game is running. The mod file is in use by the $Global:GameNameShort process."
                        Throw [IO.IOException]::New("Close $Global:GameName to update this mod.")
                    }

                    Write-Log INFO "$LogModName | Downloading."

                    If ([IO.File]::Exists($CurrentMod.FileName)) {
                        [UInt64]$OriginalSize = Get-ItemPropertyValue $CurrentMod.FileName Length
                        Rename-Item $CurrentMod.FileName $OldFile.Name @Ri_RenGlobal
                    }
                    Else {[UInt64]$OriginalSize = 0}

                    [String]$Result, [UInt64]$NewSize, [String]$NewHash = Get-ModRepoFile $CurrentMod.FileName $xPos $Status $CurrentMod.Hash

                    $OldFile.Refresh()
                    If ($OldFile.Exists) {$OldFile.Delete()}

                    [Console]::SetCursorPosition($xPos, [Console]::CursorTop)
                    Switch ($Status) {
                        'Installing'   {Write-Host -NoNewline -ForegroundColor Green "Installed      ($Result)".PadRight(48); Break}
                        'Repairing'    {Write-Host -NoNewline -ForegroundColor Green "Repaired       ($Result)".PadRight(48); Break}
                        'Updating'     {Write-Host -NoNewline -ForegroundColor Green "Updated        ($Result)".PadRight(48); Break}
                        'Reinstalling' {Write-Host -NoNewline -ForegroundColor Green "Reinstalled    ($Result)".PadRight(48); Break}
                        Default        {Write-Host -NoNewline -ForegroundColor Green "Unknown        ($Result)".PadRight(48); Break}
                    }
                    Write-Host $DoubleV_Trail
                }
                Else {
                    If ($Repair -eq 'Entry') {Write-Log INFO "$LogModName | Entry repair successful."}
                    [Console]::SetCursorPosition($xPos, [Console]::CursorTop)
                    Write-Host -NoNewline -ForegroundColor Green 'Repaired       '.PadRight(48)
                    Write-Host $DoubleV_Trail
                }

                Write-Log INFO "$LogModName | Processed successfully. $Result"
                
                Set-Utf8Content progress.tmp $CurrentMod.Name -Append

                $NewVersions    += ($CurrentMod.Name, $CurrentMod.VersionStr) -Join '='
                $DownloadedData += $NewSize - $OriginalSize
                $Successes++
            }
            Catch {
                If ($_.Exception -Is [IO.IOException]) {Write-Log WARN "$LogModName | Skipped - File in use by $Global:GameName process."}
                Else                                   {Write-Log ERROR "$LogModName | Failed - $($_.Exception.Message)"}

                Write-HostX $xPos -Color Red "Failed. See $($Global:SessionLog.Name)".PadRight(48)
                Write-Host $DoubleV_Trail

                $OldFile.Refresh()
                If ([IO.File]::Exists($CurrentMod.FileName)) {Remove-Item $CurrentMod.FileName @Ri_RenGlobal}
                If ($OldFile.Exists)                         {$OldFile.MoveTo($CurrentMod.FileName)}

                $NewVersions += ($CurrentMod.Name, $LocalMod.VersionStr) -Join '='
                $Failures++
            }
        }
    }
    #endregion

    #region Finalization
    Write-Host ($Global:UiRowLine -Replace $UiBox.LightV_H, $UiBox.LightU_H)
    
    Set-Utf8Content versions.txt $NewVersions -NoNewline
    Write-Log INFO 'Updated versions.txt.'

    Remove-Item progress.tmp @Ri_RenGlobal

    Write-Log INFO 'Cleared progress file.'

    If ($Global:DeleteDisabled)   {Remove-InactiveMods}
    If (!$Global:NoProfileConfig) {Edit-ProfileLoadOrder}

    Write-Log INFO 'Finishing up.'

    [String]$DownloadedStr = Switch ($DownloadedData) {
        {[Math]::Abs($_) -lt 1024}   {"$_ B"; Break}
        {[Math]::Abs($_) -lt 1024kB} {"$([Math]::Round($_ / 1kB, 1)) kB"; Break}
        {[Math]::Abs($_) -lt 1024MB} {"$([Math]::Round($_ / 1MB, 1)) MB"; Break}
        {[Math]::Abs($_) -ge 1024MB} {"$([Math]::Round($_ / 1GB, 2)) GB"; Break}
    }
    If ($DownloadedData -gt 0) {$DownloadedStr = "+$DownloadedStr"}

    [String]$TotalStr = Switch ((Get-ItemPropertyValue *.scs Length | Measure-Object -Sum).Sum) {
        {$_ -lt 1024}   {"$_ B"; Break}
        {$_ -lt 1024kB} {"$([Math]::Round($_ / 1kB, 1)) kB"; Break}
        {$_ -lt 1024MB} {"$([Math]::Round($_ / 1MB, 1)) MB"; Break}
        {$_ -ge 1024MB} {"$([Math]::Round($_ / 1GB, 2)) GB"; Break}
    }

    [ConsoleColor]$ColorA = Switch ($Null) {{$Failures -eq 0} {[ConsoleColor]::Green} {$Failures -gt 0 -And $Successes -eq 0} {[ConsoleColor]::Red} {$Failures -gt 0 -And $Successes -gt 0} {[ConsoleColor]::Yellow}}
    [ConsoleColor]$ColorB = ([ConsoleColor]::White, [ConsoleColor]::Yellow, [ConsoleColor]::Red)[[Math]::Min(2, [Math]::Ceiling($Invalids / 2))]
    [Hashtable]$TextColor = @{ForegroundColor = $ColorA}

    [String]$S_PluralMod, [String]$F_PluralMod, [String]$I_PluralMod = Switch-GrammaticalNumber 'mod' $Successes, $Failures, $Invalids
    #endregion

    #region Summary Display
    Write-Host ($UiBox.DoubleV.PadRight($Global:UIRowLine.Length - 1) + $UiBox.DoubleV)
    If ($Successes + $Failures -eq 0) {Write-Host -NoNewline ($UiBox.DoubleV.PadRight($Global:UIRowLine.Length - 1) + $UiBox.DoubleV); [Console]::SetCursorPosition(2, [Console]::CursorTop); Write-Host @TextColor "All mods up to date - $TotalStr"}
    If ($Successes -gt 0)             {Write-Host -NoNewline ($UiBox.DoubleV.PadRight($Global:UIRowLine.Length - 1) + $UiBox.DoubleV); [Console]::SetCursorPosition(4, [Console]::CursorTop); Write-Host @TextColor "$Successes $S_PluralMod processed successfully - $TotalStr ($DownloadedStr)"}
    If ($Failures -gt 0)              {Write-Host -NoNewline ($UiBox.DoubleV.PadRight($Global:UIRowLine.Length - 1) + $UiBox.DoubleV); [Console]::SetCursorPosition(4, [Console]::CursorTop); Write-Host @TextColor "$Failures $F_PluralMod failed to process"}
    If ($Invalids -gt 0)              {Write-Host -NoNewline ($UiBox.DoubleV.PadRight($Global:UIRowLine.Length - 1) + $UiBox.DoubleV); [Console]::SetCursorPosition(4, [Console]::CursorTop); Write-Host -ForegroundColor $ColorB "$Invalids $I_PluralMod failed to validate"}
    If ($Failures + $Invalids -gt 0)  {For ([Byte]$n = 0; $n -lt 2; $n++) {Write-Host ($UiBox.DoubleV.PadRight($Global:UiRowLine.Length - 1) + $UiBox.DoubleV)}; [Console]::SetCursorPosition(2, [Console]::CursorTop - 1); Write-Host @TextColor "Exit and restart the updater to try again"}
    
    Write-Host $Global:UiRowEnd
    Write-Log INFO 'Session completed. Waiting for user input before continuing to OnExit tasks.'

    [Void](Read-KeyPress " Press any key to$(('', " launch $Global:GameNameShort and")[$Global:StartGame]) exit")
    If ($Successes + $Failures -eq 0 -And $Global:StartGame) {
        If (!(Test-GameRunning)) {
            Open-External "steam://launch/$Global:GameAppId"
            Write-Log INFO "Started $Global:GameName."
        }
    }
    Write-Log INFO 'Exiting session.'

    Unprotect-Variables
    Exit
    #endregion
}

#region Input Handling
If (!$InputParam) {
    [String]$Out = $InputParam
    While ($True) {
        [String]$Out = Switch (Sync-Ets2ModRepo $Out) {
            {[String]::IsNullOrWhiteSpace($_)} {& $PSCommandPath; Break}
            {$Null -ne $_} {& $PSCommandPath "$_"; Break}
        }
    }
}
Else {
    Switch (Sync-Ets2ModRepo -Updated $InputParam) {
        {[String]::IsNullOrWhiteSpace($_)}    {& $PSCommandPath; Break}
        {$Null -ne $_} {& $PSCommandPath "$_"; Break}
    }
}
#endregion
