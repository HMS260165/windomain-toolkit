# OwnScripts.ps1 - eigene PowerShell-Skripte am genauen Inhalt erkennen (v5.9.1). Wird von DomainUpdate.psm1 geladen.
# Windows schreibt jeden Skriptblock, der Wörter wie Properties, Add-Type oder Marshal enthält, als Warnung 4104 ins PowerShell-Protokoll, also auch
# die Prüfungen dieses Toolkits und Skripte, die PowerShell beim Laden von Windows-Modulen (SmbShare, NetSecurity ...) selbst erzeugt.
# Regel L23 trennt darum eigene von fremden Skripten. Entscheidend ist nur die Prüfsumme (SHA-256) über den VOLLEN Text.
# Name, Pfad, Kommentar oder Konto zählen nie, denn damit könnte sich ein Angreifer tarnen. Schon ein geändertes Zeichen macht ein Skript fremd.
# Eigene Skripte verschwinden nicht, sie stehen als eigene Zeile (L89, von Windows erzeugte L88) im Ergebnis.

function Get-DUOwnScriptHash([string]$Text) {
    # Gleiche Rechnung wie auf dem Zielcomputer ($script:DUPsScriptBlock): Zeilenenden vereinheitlicht, Leerraum am Rand weg, sonst unverändert
    $t = $Text.Replace("`r`n", "`n").Trim(" `t`r`n".ToCharArray()); if (-not $t) { return '' }
    if (-not $script:DUSha) { $script:DUSha = New-Object Security.Cryptography.SHA256CryptoServiceProvider }
    [BitConverter]::ToString($script:DUSha.ComputeHash([Text.Encoding]::UTF8.GetBytes($t)), 0, 16).Replace('-', '')
}

function Add-DUOwnScript([Collections.Generic.HashSet[string]]$Set, [string]$Text, [hashtable]$Marks, [int]$Depth = 0) {
    # Alle Skriptblöcke eines Textes aufnehmen: das Ganze, jede Funktion, jeder {Block}, dazu Skripte in Zeichenketten und die eingesetzten Sammelblöcke
    if ($Depth -gt 4 -or $Text.Length -lt 20) { return }
    $tok = $null; $err = $null
    $ast = [Management.Automation.Language.Parser]::ParseInput($Text, [ref]$tok, [ref]$err)
    if (@($err).Count) { return }
    foreach ($a in $ast.FindAll({ param($n) $n -is [Management.Automation.Language.ScriptBlockAst] -or $n -is [Management.Automation.Language.FunctionDefinitionAst] -or ($n -is [Management.Automation.Language.StringConstantExpressionAst] -and $n.Value.Length -ge 60) }, $true)) {
        if ($a -is [Management.Automation.Language.StringConstantExpressionAst]) { Add-DUOwnScript $Set $a.Value $Marks ($Depth + 1); continue }
        $t = $a.Extent.Text
        [void]$Set.Add((Get-DUOwnScriptHash $t))
        if ($a -is [Management.Automation.Language.FunctionDefinitionAst] -or $t[0] -ne '{' -or -not $a.Parent) { continue }
        # Als eigenständiges Skript übertragen (WinRM) fehlen die äußeren Klammern
        $in = $t.Substring(1, $t.Length - 2); [void]$Set.Add((Get-DUOwnScriptHash $in))
        $full = $in; foreach ($m in $Marks.Keys) { $full = $full.Replace($m, $Marks[$m]) }
        if ($full -ne $in) { Add-DUOwnScript $Set $full @{} ($Depth + 1) }
    }
}

function Get-DUOwnScriptFile {
    # Programmdateien von Toolkit und, falls geladen, WinDomain Toolkit Plus. Konfiguration, Berichte und Zwischenspeicher gehören nicht dazu.
    $top = Split-Path $script:ModuleRoot -Parent
    Get-ChildItem -Path (Join-Path $script:ModuleRoot '*'), (Join-Path $script:ModuleRoot 'Private\*') -Include *.ps1, *.psm1 -File -ErrorAction SilentlyContinue
    if (Test-Path -LiteralPath (Join-Path $top 'Show-DomainUpdateGui.ps1')) {
        # nur die beiden Programme selbst: Was sonst jemand in diesen Ordner legt, ist nicht unseres
        foreach ($n in 'Show-DomainUpdateGui.ps1', 'Start-DomainUpdate.ps1') { Get-Item -LiteralPath (Join-Path $top $n) -ErrorAction SilentlyContinue }
        Get-ChildItem -Path (Join-Path $top 'Tools\*') -Include *.ps1 -File -ErrorAction SilentlyContinue
    }
    $p = @(Get-Module DomainUpdatePlus)[0]
    if ($p -and $p.ModuleBase) {
        Get-ChildItem -Path (Join-Path $p.ModuleBase '*') -Include *.ps1, *.psm1 -File -ErrorAction SilentlyContinue
        $up = Split-Path $p.ModuleBase -Parent; Get-ChildItem -Path (Join-Path $up '*') -Include Plus-*.ps1 -File -ErrorAction SilentlyContinue
    }
}

function Get-DUOwnScriptSet {
    <# Prüfsummen aller eigenen Skriptblöcke: laufende Fassung (aus den Programmdateien berechnet), ausgelieferte Liste früherer Versionen (EigeneSkripte.txt)
       und die Fassungen, die hier in den letzten 40 Tagen liefen (Config\EigeneSkripte.json), damit Ereignisse von vor einem Update nicht fremd wirken. #>
    param([string]$StatePath = (Join-Path $script:ModuleRoot 'Config\EigeneSkripte.json'))
    $files = @(Get-DUOwnScriptFile | Sort-Object FullName -Unique)
    $sig = Get-DUOwnScriptHash (($files | ForEach-Object { "$($_.FullName)|$($_.Length)|$($_.LastWriteTimeUtc.Ticks)" }) -join "`n")
    if ($script:DUOwnScripts -and $script:DUOwnScripts.Sig -eq $sig) { return , $script:DUOwnScripts.Set }
    $now = New-Object 'Collections.Generic.HashSet[string]'; $marks = @{ '#<AV-ERKENNUNG>#' = $script:AvDetectBlock.ToString(); '#<DIENSTKONTEN>#' = $script:LogonScanBlock.ToString() }
    foreach ($f in $files) { try { Add-DUOwnScript $now ([IO.File]::ReadAllText($f.FullName, [Text.Encoding]::UTF8)) $marks } catch { Write-DULog "Eigene Skripte: $($f.Name): $($_.Exception.Message)" 'WARN' } }
    # Der Scan aus den Subnetzen setzt sein Skript aus Funktionen zusammen (SubnetScan.ps1), der ganze Text steht darum in keiner Datei
    try { Add-DUOwnScript $now (Get-DUSubnetScanText) $marks } catch { Write-DULog "Eigene Skripte: Subnetz-Scan: $($_.Exception.Message)" 'WARN' }
    $set = New-Object 'Collections.Generic.HashSet[string]' (, [string[]]@($now))
    $list = Join-Path $script:ModuleRoot 'Private\EigeneSkripte.txt'
    if (Test-Path -LiteralPath $list) { foreach ($l in [IO.File]::ReadAllLines($list)) { if ($l -match '^[0-9A-F]{32}$') { [void]$set.Add($l) } } }
    $t0 = [DateTimeOffset]::UtcNow.ToUnixTimeSeconds(); $keep = @()
    if (Test-Path -LiteralPath $StatePath) { try { $keep = @(([IO.File]::ReadAllText($StatePath) | ConvertFrom-Json).Fassungen | Where-Object { $_.Sig -ne $sig -and [long]$_.At -gt $t0 - 40 * 86400 } | Select-Object -Last 4) } catch { } }
    foreach ($k in $keep) { foreach ($h in ([string]$k.Hashes -split ' ')) { if ($h -match '^[0-9A-F]{32}$') { [void]$set.Add($h) } } }
    try { [IO.File]::WriteAllText($StatePath, (ConvertTo-Json -Depth 4 -Compress -InputObject @{ Fassungen = @($keep) + @(@{ Sig = $sig; At = $t0; Hashes = (@($now) -join ' ') }) })) } catch { }
    [void]$set.Remove(''); $script:DUOwnScripts = @{ Sig = $sig; Set = $set }
    , $set
}

# Läuft auf dem Zielcomputer: markierte Skripte (4104, Warnung) lesen, geteilte Ereignisse zusammensetzen, gleiche Texte zusammenfassen.
# Ob ein Skript eigen ist, entscheidet nie der Zielcomputer. Unvollständige Texte bekommen keine Prüfsumme und gelten damit als fremd.
$script:DUPsScriptBlock = {
    param([datetime]$Since, [int]$Max, [string]$Text, [int]$Len, [hashtable]$Known)
    $sha = New-Object Security.Cryptography.SHA256CryptoServiceProvider; $edge = " `t`r`n".ToCharArray()
    $gen = '^\s*#requires -version 3\.0\s+try \{ Microsoft\.PowerShell\.Core\\Set-StrictMode -Off \} catch \{ \}\s+\$script:MyModule = [^\r\n]+\s+\$script:ClassName = ''((?:[^'']|'''')+)'''; $cls = @{}; $win = @{}
    $parts = @{}; $found = @{}; $s = @{ n = 0; events = 0; oldest = ''; cut = 0 }
    $add = {
        param([string]$body, [bool]$whole, $at, [string]$file, [string]$id)
        $s.n++
        if ($Text -and $body.IndexOf($Text, [StringComparison]::OrdinalIgnoreCase) -lt 0) { return }
        $h = ''; if ($whole) { $h = [BitConverter]::ToString($sha.ComputeHash([Text.Encoding]::UTF8.GetBytes($body.Replace("`r`n", "`n").Trim($edge))), 0, 16).Replace('-', '') }
        $k = if ($whole) { $h } else { "?$id" }
        if ($whole -and -not $file -and $body -match $gen) { $cls[$h] = $Matches[1].Replace("''", "'") }
        if (-not $found.ContainsKey($k)) { $b = ($body.Substring(0, [math]::Min($body.Length, 4000)) -replace '\s+', ' ').Trim(); if ($b.Length -gt $Len) { $b = $b.Substring(0, $Len) + ' …' }; $found[$k] = @{ H = $h; N = 0; First = $at; Last = $at; Path = $file; Sample = $b; T = (New-Object Collections.Generic.List[datetime]) } }
        $o = $found[$k]; $o.N++; $o.T.Add($at); if ($at -lt $o.First) { $o.First = $at }; if ($at -gt $o.Last) { $o.Last = $at; $o.Path = $file }
    }
    Get-WinEvent -FilterHashtable @{ LogName = 'Microsoft-Windows-PowerShell/Operational'; Id = 4104; Level = 3; StartTime = $Since } -MaxEvents $Max -ErrorAction Stop | ForEach-Object {
        $p = $_.Properties; $no = [int]$p[0].Value; $of = [int]$p[1].Value; $id = [string]$p[3].Value; $file = if ($p.Count -gt 4) { [string]$p[4].Value } else { '' }
        $s.events++; $s.oldest = $id
        if ($of -le 1) { & $add ([string]$p[2].Value) $true $_.TimeCreated $file $id }
        else {
            if (-not $parts.ContainsKey($id)) { $parts[$id] = @{ of = $of; at = $_.TimeCreated; file = $file; t = @{} } }
            $parts[$id].t[$no] = [string]$p[2].Value
            if ($parts[$id].t.Count -eq $of) { $x = $parts[$id]; $parts.Remove($id); & $add (@(foreach ($i in 1..$of) { $x.t[$i] }) -join '') $true $x.at $x.file $id }
        }
    }
    foreach ($id in @($parts.Keys)) {
        $x = $parts[$id]
        # Das älteste Skript kann am Rand des Protokolls abgeschnitten sein (Anfang schon überschrieben), das ist kein Fund
        if ($id -eq $s.oldest -and -not $x.t.ContainsKey(1)) { $s.cut++; continue }
        & $add (@(foreach ($i in @($x.t.Keys | Sort-Object)) { $x.t[$i] }) -join ' [...] ') $false $x.at $x.file $id
    }
    # Skripte, die PowerShell aus den CDXML-Dateien von Windows erzeugt: Der Anfang ist nur ein Hinweis, er ließe sich nachmachen. Darum das Modul aus dem
    # Windows-Ordner (gültige Signatur von Windows) in einer eigenen Umgebung laden und den ganzen Text vergleichen. Was für diesen Computer schon geprüft ist, kommt mit $Known.
    $name = if ($env:COMPUTERNAME) { $env:COMPUTERNAME.ToUpperInvariant() } else { '' }; $old = if ($Known) { [string]$Known[$name] } else { '' }
    $todo = @(foreach ($h in $cls.Keys) { if ($old.IndexOf($h.Substring(0, 8), [StringComparison]::Ordinal) -lt 0) { $h } })
    if ($todo.Count) {
        $ps = $null
        try {
            $want = @{}; foreach ($h in $todo) { $want[$cls[$h]] = $true }
            $dirs = @{}; $mods = Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\Modules'
            foreach ($f in @(Get-ChildItem -LiteralPath $mods -Recurse -Filter *.cdxml -File -ErrorAction SilentlyContinue)) {
                if ([IO.File]::ReadAllText($f.FullName) -match '<Class\s[^>]*?ClassName\s*=\s*"([^"]+)"' -and $want.ContainsKey($Matches[1])) { $dirs[$f.Directory.FullName] = $true }
            }
            $ps = [powershell]::Create()
            foreach ($d in @($dirs.Keys)) {
                $psd = Join-Path $d ((Split-Path $d -Leaf) + '.psd1'); if (-not (Test-Path -LiteralPath $psd)) { continue }
                $sig = @(Get-ChildItem -LiteralPath $d -Recurse -File -ErrorAction Stop | Where-Object { $_.Extension -in '.cdxml', '.psd1', '.psm1' -and $_.FullName -notmatch '\\[a-z]{2}(-[A-Za-z]+)+\\' } | ForEach-Object { Get-AuthenticodeSignature -LiteralPath $_.FullName })
                if (-not $sig.Count -or @($sig | Where-Object { [string]$_.Status -ne 'Valid' -or -not $_.IsOSBinary }).Count) { continue }
                $ps.Commands.Clear(); $ps.Streams.ClearStreams()
                [void]$ps.AddScript('param($p) $m = Import-Module $p -PassThru -DisableNameChecking -WarningAction SilentlyContinue; foreach ($x in @($m) + @($m.NestedModules)) { [string]$x.Definition }').AddArgument($psd)
                try { foreach ($t in $ps.Invoke()) { if ([string]$t) { $win[[BitConverter]::ToString($sha.ComputeHash([Text.Encoding]::UTF8.GetBytes(([string]$t).Replace("`r`n", "`n").Trim($edge))), 0, 16).Replace('-', '')] = $true } } } catch { }
            }
        } catch { } finally { if ($ps) { $ps.Dispose() } }
    }
    $all = @($found.Values | Sort-Object { $_.Last } -Descending)
    $rest = 0; foreach ($x in @($all | Select-Object -Skip 400)) { $rest += $x.N }
    # P = meiste Ereignisse innerhalb von 7 Tagen, danach richtet sich die Bewertung bei längeren Zeiträumen
    $peak = { param($l) $a = @($l | Sort-Object); $j = 0; $best = 0; for ($i = 0; $i -lt $a.Count; $i++) { while (($a[$i] - $a[$j]).TotalDays -gt 7) { $j++ }; if ($i - $j + 1 -gt $best) { $best = $i - $j + 1 } }; $best }
    $list = @(foreach ($x in @($all | Select-Object -First 400)) { [pscustomobject]@{ H = $x.H; N = $x.N; P = (& $peak $x.T); First = $x.First.ToString('o'); Last = $x.Last.ToString('o'); Path = $x.Path; Sample = $x.Sample; W = [int]($x.H -and $win.ContainsKey($x.H)) } })
    [pscustomobject]@{ Total = $s.n; Json = (ConvertTo-Json -Compress -Depth 3 -InputObject @{ Total = $s.n; Capped = ($s.events -ge $Max); Rest = $rest; Scripts = $list }) }
}

function Get-DUWinScriptPath { Join-Path $script:ModuleRoot 'Config\WindowsSkripte.json' }
function Get-DUWinScriptState {
    # Je Computer die geprüften Skripte aus Windows-Modulen (Prüfsummen). Getrennt je Computer, damit ein übernommener Computer nicht für andere aussagen kann.
    $s = @{}; $f = Get-DUWinScriptPath
    if (Test-Path -LiteralPath $f) { try { foreach ($p in ([IO.File]::ReadAllText($f) | ConvertFrom-Json).PSObject.Properties) { $s[$p.Name] = $p.Value } } catch { } }
    $s
}
function Get-DUWinScriptKnown([string[]]$ComputerName) {
    # Für den Zielcomputer nur die ersten 8 Zeichen: Sie ersparen dort die erneute Prüfung, entschieden wird hier mit der vollen Prüfsumme
    $s = Get-DUWinScriptState; $k = @{}
    foreach ($c in $ComputerName) { $n = ($c -split '\.')[0].ToUpperInvariant(); if ($s[$n]) { $k[$n] = (@(([string]$s[$n].h -split ' ') | Where-Object { $_.Length -ge 8 } | ForEach-Object { $_.Substring(0, 8) }) -join ' ') } }
    $k
}
function Split-DUPsScript([string]$Json, [string]$Computer) {
    # Ergebnis eines Computers teilen: Own = eigene, Win = von Windows erzeugte (dort am signierten Modul geprüft), Other = alle übrigen. Was über die Liste hinausgeht (Rest), zählt als fremd.
    $o = $Json | ConvertFrom-Json; $set = Get-DUOwnScriptSet; $pc = ($Computer -split '\.')[0].ToUpperInvariant()
    $st = Get-DUWinScriptState; $have = @(if ($st[$pc]) { [string]$st[$pc].h -split ' ' | Where-Object { $_ } }); $new = @()
    $own = @(); $win = @(); $other = @()
    foreach ($x in @($o.Scripts)) {
        if (-not $x) { continue }; $h = [string]$x.H
        if ($h -and $set.Contains($h)) { $own += $x }
        elseif ($h -and $x.PSObject.Properties['W'] -and [int]$x.W) { $win += $x; if ($have -notcontains $h) { $new += $h } }
        elseif ($h -and $have -contains $h) { $win += $x }
        else { $other += $x }
    }
    if ($new.Count -and $pc) {
        $now = [DateTimeOffset]::UtcNow.ToUnixTimeSeconds(); $st[$pc] = [pscustomobject]@{ at = $now; h = (@($have + $new | Select-Object -Last 600) -join ' ') }
        foreach ($k in @($st.Keys)) { if ([long]$st[$k].at -lt $now - 400 * 86400) { $st.Remove($k) } }
        try { [IO.File]::WriteAllText((Get-DUWinScriptPath), (ConvertTo-Json -Compress -InputObject $st)) } catch { }
    }
    $sum = { param($l) $n = 0; foreach ($x in $l) { $n += [int]$x.N }; $n }
    $less = 0; foreach ($x in $other) { if ($x.PSObject.Properties['P'] -and [int]$x.P -gt 0) { $less += [int]$x.N - [int]$x.P } }
    [pscustomobject]@{ OtherPeakLess = $less; Own = $own; Win = $win; Other = $other; OwnCount = (& $sum $own); WinCount = (& $sum $win); OtherCount = (& $sum $other) + [int]$o.Rest; Capped = [bool]$o.Capped }
}

# Herkunft neuer Dienste und Aufgaben (ab 5.12): Der Prüfblock ($script:DUOriginBlock, ExposureBlocks.ps1) prüft auf dem Zielcomputer die Signatur des Herstellers.
# Ninite löscht seine Dateien nach der Installation. Darum merkt sich das Toolkit jede bestandene Prüfung 40 Tage lang, und zwar nur für genau diesen Eintrag:
# Zeile = Hersteller, Computer, Sekunde, Name, Befehl (mit Tabulator getrennt). Andere Einträge und andere Computer werden damit nie freigesprochen.
function Get-DUOriginProofPath { Join-Path $script:ModuleRoot 'Config\Herkunft.json' }
function Get-DUOriginProof {
    $f = Get-DUOriginProofPath; if (-not (Test-Path -LiteralPath $f)) { return }
    $min = [DateTimeOffset]::UtcNow.ToUnixTimeSeconds() - 40 * 86400
    try { foreach ($l in @(([IO.File]::ReadAllText($f) | ConvertFrom-Json).Zeilen)) { $x = ([string]$l).Split("`t"); if ($x.Count -eq 5 -and [long]$x[2] -gt $min) { [string]$l } } } catch { }
}
function Add-DUOriginProof([string]$Computer, [string[]]$Lines) {
    # Ein Computer kann nur für sich selbst aussagen
    $pc = ($Computer -split '\.')[0].ToUpperInvariant(); $old = @(Get-DUOriginProof)
    $new = @($Lines | Where-Object { $_ -and $_ -match '^(Ninite|Ninite Agent)\t([^\t]+)\t\d{1,11}\t[^\t]*\t[^\t]+$' -and ($Matches[2] -eq $pc -or ($pc.Length -gt 15 -and $Matches[2] -eq $pc.Substring(0, 15))) -and $old -cnotcontains $_ })
    if (-not $new.Count) { return }
    try { [IO.File]::WriteAllText((Get-DUOriginProofPath), (ConvertTo-Json -Compress -InputObject @{ Zeilen = @($old + $new | Select-Object -Last 300) })) } catch { Write-DULog "Herkunft merken: $($_.Exception.Message)" 'WARN' }
}
