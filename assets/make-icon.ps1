# Draws the diskwatch application icon (original artwork in the macOS "rounded square" style)
# and writes assets/icon.png (window icon), assets/icon.ico and assets/icon.res (linked into the
# executables by build.rs, so no resource compiler is needed). Run with Windows PowerShell:
#   powershell -NoProfile -File assets\make-icon.ps1
$ErrorActionPreference = 'Stop'
Add-Type -AssemblyName System.Drawing

$dir = $PSScriptRoot
$sizes = 16, 20, 24, 32, 40, 48, 64, 128, 256

function New-Color($a, $r, $g, $b) { [System.Drawing.Color]::FromArgb($a, $r, $g, $b) }

# Superellipse |x|^5 + |y|^5 = 1: the continuous-corner outline of macOS icons.
function New-Squircle($cx, $cy, $half) {
    $pts = New-Object 'System.Drawing.PointF[]' 360
    for ($i = 0; $i -lt 360; $i++) {
        $t = $i * [Math]::PI / 180
        $c = [Math]::Cos($t); $s = [Math]::Sin($t)
        $x = $cx + $half * [Math]::Sign($c) * [Math]::Pow([Math]::Abs($c), 0.4)
        $y = $cy + $half * [Math]::Sign($s) * [Math]::Pow([Math]::Abs($s), 0.4)
        $pts[$i] = New-Object System.Drawing.PointF([single]$x, [single]$y)
    }
    $path = New-Object System.Drawing.Drawing2D.GraphicsPath
    $path.AddPolygon($pts)
    $path
}

function New-Gradient($y0, $y1, $c0, $c1) {
    New-Object System.Drawing.Drawing2D.LinearGradientBrush(
        (New-Object System.Drawing.PointF(0, [single]$y0)),
        (New-Object System.Drawing.PointF(0, [single]$y1)), $c0, $c1)
}

function Add-Circle($g, $brush, $cx, $cy, $r) {
    $g.FillEllipse($brush, [single]($cx - $r), [single]($cy - $r), [single](2 * $r), [single](2 * $r))
}

# Artwork on a 1024 x 1024 canvas.
function New-Master {
    $bmp = New-Object System.Drawing.Bitmap(1024, 1024)
    $g = [System.Drawing.Graphics]::FromImage($bmp)
    $g.SmoothingMode = 'AntiAlias'
    $g.PixelOffsetMode = 'HighQuality'

    # Soft drop shadow, then the blue body with a light top edge.
    for ($i = 6; $i -ge 1; $i--) {
        $b = New-Object System.Drawing.SolidBrush((New-Color 12 0 0 0))
        $g.FillPath($b, (New-Squircle 512 (522 + $i * 2) (468 + $i * 3)))
    }
    $body = New-Squircle 512 504 472
    $g.FillPath((New-Gradient 30 980 (New-Color 255 74 168 255) (New-Color 255 18 58 180)), $body)
    $g.DrawPath((New-Object System.Drawing.Pen((New-Gradient 30 980 (New-Color 150 255 255 255) (New-Color 20 255 255 255)), 7)), $body)

    # Silver disk platter with grooves and hub.
    Add-Circle $g (New-Object System.Drawing.SolidBrush((New-Color 60 0 20 70))) 512 530 338
    Add-Circle $g (New-Gradient 170 840 (New-Color 255 255 255 255) (New-Color 255 188 202 224)) 512 504 334
    foreach ($r in 290, 244, 198) {
        $pen = New-Object System.Drawing.Pen((New-Color 55 90 110 150), 5)
        $g.DrawEllipse($pen, [single](512 - $r), [single](504 - $r), [single](2 * $r), [single](2 * $r))
    }
    Add-Circle $g (New-Gradient 380 630 (New-Color 255 150 166 194) (New-Color 255 232 238 248)) 512 504 118
    Add-Circle $g (New-Object System.Drawing.SolidBrush((New-Color 255 28 48 96))) 512 504 46

    # Activity band with a read/write pulse (the green and blue-white of the graphs).
    $band = New-Object System.Drawing.Drawing2D.GraphicsPath
    $band.AddArc(108, 598, 150, 150, 180, 90); $band.AddArc(766, 598, 150, 150, 270, 90)
    $band.AddArc(766, 718, 150, 150, 0, 90); $band.AddArc(108, 718, 150, 150, 90, 90)
    $band.CloseFigure()
    $g.FillPath((New-Gradient 598 868 (New-Color 250 30 40 66) (New-Color 250 10 16 32)), $band)
    $xy = 170,760, 290,760, 345,700, 420,820, 505,640, 590,790, 645,735, 700,760, 854,760
    $line = New-Object 'System.Drawing.PointF[]' ($xy.Count / 2)
    for ($i = 0; $i -lt $line.Count; $i++) { $line[$i] = New-Object System.Drawing.PointF($xy[2 * $i], $xy[2 * $i + 1]) }
    foreach ($style in @(@((New-Color 60 64 230 120), 66), @((New-Color 255 64 230 120), 34))) {
        $pen = New-Object System.Drawing.Pen($style[0], $style[1])
        $pen.LineJoin = 'Round'; $pen.StartCap = 'Round'; $pen.EndCap = 'Round'
        $g.DrawLines($pen, $line)
    }
    $g.Dispose()
    $bmp
}

function Get-Png($master, $size) {
    $bmp = New-Object System.Drawing.Bitmap($size, $size)
    $g = [System.Drawing.Graphics]::FromImage($bmp)
    $g.InterpolationMode = 'HighQualityBicubic'
    $g.PixelOffsetMode = 'HighQuality'
    $g.CompositingQuality = 'HighQuality'
    $g.DrawImage($master, 0, 0, $size, $size)
    $g.Dispose()
    $ms = New-Object System.IO.MemoryStream
    $bmp.Save($ms, [System.Drawing.Imaging.ImageFormat]::Png)
    $bmp.Dispose()
    , $ms.ToArray()
}

$master = New-Master
$images = foreach ($s in $sizes) { [pscustomobject]@{ Size = $s; Data = (Get-Png $master $s) } }
[System.IO.File]::WriteAllBytes("$dir\icon.png", ($images | Where-Object Size -eq 256).Data)

# .ico: header, directory, PNG payloads.
$ms = New-Object System.IO.MemoryStream
$w = New-Object System.IO.BinaryWriter($ms)
$w.Write([uint16]0); $w.Write([uint16]1); $w.Write([uint16]$images.Count)
$offset = 6 + 16 * $images.Count
foreach ($i in $images) {
    $w.Write([byte]($i.Size % 256)); $w.Write([byte]($i.Size % 256)); $w.Write([byte]0); $w.Write([byte]0)
    $w.Write([uint16]1); $w.Write([uint16]32); $w.Write([uint32]$i.Data.Length); $w.Write([uint32]$offset)
    $offset += $i.Data.Length
}
foreach ($i in $images) { $w.Write([byte[]]$i.Data) }
$w.Flush()
[System.IO.File]::WriteAllBytes("$dir\icon.ico", $ms.ToArray())

# .res: the 32-byte empty marker, one RT_ICON (3) per image, one RT_GROUP_ICON (14).
function Add-Resource($w, $type, $id, $flags, [byte[]]$data) {
    $w.Write([uint32]$data.Length); $w.Write([uint32]32)
    $w.Write([uint16]0xFFFF); $w.Write([uint16]$type); $w.Write([uint16]0xFFFF); $w.Write([uint16]$id)
    $w.Write([uint32]0); $w.Write([uint16]$flags); $w.Write([uint16]0x0409); $w.Write([uint32]0); $w.Write([uint32]0)
    $w.Write($data)
    for ($p = $data.Length % 4; $p -ne 0 -and $p -lt 4; $p++) { $w.Write([byte]0) }
}
$ms = New-Object System.IO.MemoryStream
$w = New-Object System.IO.BinaryWriter($ms)
$w.Write([uint32]0); $w.Write([uint32]32); $w.Write([uint16]0xFFFF); $w.Write([uint16]0); $w.Write([uint16]0xFFFF); $w.Write([uint16]0)
$w.Write((New-Object byte[] 16))
$group = New-Object System.IO.MemoryStream
$gw = New-Object System.IO.BinaryWriter($group)
$gw.Write([uint16]0); $gw.Write([uint16]1); $gw.Write([uint16]$images.Count)
$id = 1
foreach ($i in $images) {
    Add-Resource $w 3 $id 0x1010 $i.Data
    $gw.Write([byte]($i.Size % 256)); $gw.Write([byte]($i.Size % 256)); $gw.Write([byte]0); $gw.Write([byte]0)
    $gw.Write([uint16]1); $gw.Write([uint16]32); $gw.Write([uint32]$i.Data.Length); $gw.Write([uint16]$id)
    $id++
}
$gw.Flush()
Add-Resource $w 14 1 0x1030 $group.ToArray()
$w.Flush()
[System.IO.File]::WriteAllBytes("$dir\icon.res", $ms.ToArray())
$master.Dispose()
"wrote icon.png, icon.ico, icon.res"
