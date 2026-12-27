<#
    Build-EigeneSkripte.ps1 - Liste der Prüfsummen früherer Versionen erzeugen (DomainUpdate\Private\EigeneSkripte.txt).

    Die Loganalyse erkennt die Skripte der laufenden Version aus den Programmdateien. Ereignisse von vor einem Update stammen aus der
    Version davor, deren Prüfsummen stehen in dieser Liste. Vor jeder Version ausführen:
      pwsh -File Tools/Build-EigeneSkripte.ps1 -Refs v5.8.0, v5.9.0 [-PlusRoot ../windomain-toolkit-plus -PlusRefs v0.43.0]
#>
param([Parameter(Mandatory)][string[]]$Refs, [string]$PlusRoot, [string[]]$PlusRefs = @())
$ErrorActionPreference = 'Stop'
$root = Split-Path $PSScriptRoot -Parent
. (Join-Path $root 'DomainUpdate/Private/OwnScripts.ps1')
$set = New-Object 'Collections.Generic.HashSet[string]'
function Add-Version([string]$Repo, [string]$Ref, [string[]]$Paths) {
    $files = @(& git -C $Repo ls-tree -r --name-only $Ref -- $Paths | Where-Object { $_ -match '\.(ps1|psm1)$' })
    if ($LASTEXITCODE -or -not $files.Count) { throw "Keine Dateien in $Ref." }
    $tmp = Join-Path ([IO.Path]::GetTempPath()) ([guid]::NewGuid().ToString('n')); New-Item -ItemType Directory -Path $tmp | Out-Null
    try {
        & git -C $Repo archive --format=zip -o (Join-Path $tmp 'a.zip') $Ref -- $files; if ($LASTEXITCODE) { throw "git archive $Ref" }
        Expand-Archive -Path (Join-Path $tmp 'a.zip') -DestinationPath (Join-Path $tmp 'a')
        $all = @(Get-ChildItem -LiteralPath (Join-Path $tmp 'a') -Recurse -File -Include *.ps1, *.psm1)
        $marks = @{}
        foreach ($f in $all) {
            foreach ($m in @(@('#<AV-ERKENNUNG>#', 'AvDetectBlock'), @('#<DIENSTKONTEN>#', 'LogonScanBlock'))) {
                $s = [IO.File]::ReadAllText($f.FullName, [Text.Encoding]::UTF8); if ($s -notmatch ('(?m)^\$script:' + $m[1] + '\s*=\s*\{')) { continue }
                $tok = $null; $err = $null; $ast = [Management.Automation.Language.Parser]::ParseInput($s, [ref]$tok, [ref]$err)
                $b = $ast.Find({ param($n) $n -is [Management.Automation.Language.AssignmentStatementAst] -and $n.Left.Extent.Text -eq ('$script:' + $m[1]) }, $true).Right.Extent.Text
                $marks[$m[0]] = $b.Substring(1, $b.Length - 2)
            }
        }
        $n = $set.Count; foreach ($f in $all) { Add-DUOwnScript $set ([IO.File]::ReadAllText($f.FullName, [Text.Encoding]::UTF8)) $marks }
        Write-Host ("  {0,-10} {1,3} Dateien, {2,4} neue Prüfsummen" -f $Ref, $all.Count, ($set.Count - $n))
    } finally { Remove-Item -LiteralPath $tmp -Recurse -Force }
}
foreach ($r in $Refs) { Add-Version $root $r @('DomainUpdate', 'Show-DomainUpdateGui.ps1', 'Start-DomainUpdate.ps1', 'Tools') }
foreach ($r in $PlusRefs) { Add-Version $PlusRoot $r @('gateway') }
[void]$set.Remove('')
$head = @('# Prüfsummen eigener Skripte früherer Versionen (SHA-256, erste 16 Byte). Erzeugt mit Tools\Build-EigeneSkripte.ps1, nicht von Hand ändern.', "# Toolkit: $($Refs -join ', ')$(if ($PlusRefs) { "; Plus: $($PlusRefs -join ', ')" })")
[IO.File]::WriteAllText((Join-Path $root 'DomainUpdate/Private/EigeneSkripte.txt'), (($head + @($set | Sort-Object)) -join "`n") + "`n", (New-Object Text.UTF8Encoding($true)))
Write-Host "$($set.Count) Prüfsummen geschrieben."
