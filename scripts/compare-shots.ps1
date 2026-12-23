<#
.SYNOPSIS
Compare two folders of headless UI screenshots (D53), pixel by pixel.

.DESCRIPTION
Make one folder before a UI change and one after it:
  $env:DW_SHOTS_DIR='<folder>'; cargo test -p diskwatch-gui ui_check::shots -- --ignored
then run this script. It lists the files that differ most, with the box around the differing
pixels, and the files present on one side only. It reads PNGs only and writes nothing.

.PARAMETER Tolerance
A pixel differs when one colour channel moved by more than this (0-255).

.PARAMETER IgnoreBottom
Rows ignored at the bottom: the status line carries the build time.

.PARAMETER FailOver
Exit with code 1 when a file differs in more than this percentage of its pixels, has another
size, or exists on one side only.

.PARAMETER Top
How many of the most different files are listed.

.EXAMPLE
.\scripts\compare-shots.ps1 ..\diskwatch-shots\before ..\diskwatch-shots\after
#>
param(
    [Parameter(Mandatory)][string]$Before,
    [Parameter(Mandatory)][string]$After,
    [ValidateRange(0, 255)][int]$Tolerance = 12,
    [ValidateRange(0, 500)][int]$IgnoreBottom = 26,
    [ValidateRange(0.0, 100.0)][double]$FailOver = 0.2,
    [ValidateRange(1, 10000)][int]$Top = 20
)
$ErrorActionPreference = 'Stop'
$beforeDir = (Resolve-Path -LiteralPath $Before).Path
$afterDir = (Resolve-Path -LiteralPath $After).Path

Add-Type -AssemblyName System.Drawing
Add-Type -ReferencedAssemblies System.Drawing -TypeDefinition @'
using System;
using System.Drawing;
using System.Drawing.Imaging;
using System.Runtime.InteropServices;
public static class ShotDiff {
    static byte[] Load(string path, out int w, out int h) {
        using (var b = new Bitmap(path)) {
            w = b.Width; h = b.Height;
            var d = b.LockBits(new Rectangle(0, 0, w, h), ImageLockMode.ReadOnly, PixelFormat.Format32bppArgb);
            var a = new byte[checked(w * h * 4)];
            Marshal.Copy(d.Scan0, a, 0, a.Length);
            b.UnlockBits(d);
            return a;
        }
    }
    // { percent of differing pixels, x0, y0, x1, y1 }; percent -1 when the sizes differ.
    public static double[] Compare(string p, string q, int tolerance, int ignoreBottom) {
        int w, h, w2, h2;
        var a = Load(p, out w, out h);
        var b = Load(q, out w2, out h2);
        if (w != w2 || h != h2) return new double[] { -1, 0, 0, 0, 0 };
        int rows = Math.Max(h - ignoreBottom, 0);
        long n = 0;
        int x0 = w, y0 = h, x1 = 0, y1 = 0;
        for (int y = 0; y < rows; y++)
            for (int x = 0; x < w; x++) {
                int i = (y * w + x) * 4;
                if (Math.Abs(a[i] - b[i]) > tolerance || Math.Abs(a[i + 1] - b[i + 1]) > tolerance
                    || Math.Abs(a[i + 2] - b[i + 2]) > tolerance) {
                    n++;
                    x0 = Math.Min(x0, x); x1 = Math.Max(x1, x);
                    y0 = Math.Min(y0, y); y1 = Math.Max(y1, y);
                }
            }
        double percent = rows == 0 ? 0 : 100.0 * n / ((long)w * rows);
        return new double[] { percent, x0, y0, x1, y1 };
    }
}
'@

$old = @(Get-ChildItem -LiteralPath $beforeDir -Filter *.png -File | ForEach-Object Name)
$new = @(Get-ChildItem -LiteralPath $afterDir -Filter *.png -File | ForEach-Object Name)
if ($old.Count -eq 0 -and $new.Count -eq 0) { throw "no PNG files in either folder" }

$results = foreach ($name in ($old | Where-Object { $new -contains $_ })) {
    $r = [ShotDiff]::Compare((Join-Path $beforeDir $name), (Join-Path $afterDir $name), $Tolerance, $IgnoreBottom)
    $box = if ($r[0] -gt 0) { '{0},{1} - {2},{3}' -f $r[1], $r[2], $r[3], $r[4] } elseif ($r[0] -lt 0) { 'other size' } else { '' }
    $percent = if ($r[0] -lt 0) { 100.0 } else { $r[0] }
    [pscustomobject]@{ File = $name; Percent = $percent; Box = $box }
}
$results = @($results)
$onlyBefore = @($old | Where-Object { $new -notcontains $_ })
$onlyAfter = @($new | Where-Object { $old -notcontains $_ })
$over = @($results | Where-Object { $_.Percent -gt $FailOver -or $_.Box -eq 'other size' })

"compared $($results.Count), identical $(@($results | Where-Object { $_.Percent -eq 0 -and -not $_.Box }).Count), over $FailOver% $($over.Count)"
$results | Where-Object { $_.Percent -gt 0 } | Sort-Object Percent -Descending | Select-Object -First $Top |
    ForEach-Object { '{0,7:N2}%  {1}  [{2}]' -f $_.Percent, $_.File, $_.Box }
$onlyBefore | ForEach-Object { "only before: $_" }
$onlyAfter | ForEach-Object { "only after: $_" }
if ($over.Count -or $onlyBefore.Count -or $onlyAfter.Count) { exit 1 }
exit 0
