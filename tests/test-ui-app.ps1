param(
    [Parameter(Mandatory = $true)][string]$StateFile,
    [Parameter(Mandatory = $true)][string]$TextFile,
    [Parameter(Mandatory = $true)][string]$ClickFile
)

# Small WinForms window used by server\mcp\test\mcp-control.mjs (control mode) to verify mouse/keyboard/window tools
# without sending synthetic input to arbitrary windows on the desktop.
# Make this process DPI-aware so PointToScreen returns physical pixels (the agent is DPI-aware too).
Add-Type @"
using System;
using System.Runtime.InteropServices;
public static class NT6BridgeNativeDpi {
    [DllImport("user32.dll")]
    public static extern bool SetProcessDPIAware();
}
"@
[void][NT6BridgeNativeDpi]::SetProcessDPIAware()
Add-Type -AssemblyName System.Windows.Forms
Add-Type -AssemblyName System.Drawing
[System.Windows.Forms.Application]::EnableVisualStyles()

$utf8 = New-Object System.Text.UTF8Encoding($false)
$script:closedLogged = $false

$form = New-Object System.Windows.Forms.Form
$form.Text = "NT6Bridge UI Test"
$form.StartPosition = "Manual"
$form.Location = New-Object System.Drawing.Point(140, 120)
$form.ClientSize = New-Object System.Drawing.Size(640, 360)
$form.FormBorderStyle = "FixedSingle"
$form.MaximizeBox = $false
# TopMost keeps the test window above foreground-stealing host apps during automated tests.
$form.TopMost = $true

$box = New-Object System.Windows.Forms.TextBox
$box.Name = "InputBox"
$box.Multiline = $true
$box.ScrollBars = "Vertical"
$box.Location = New-Object System.Drawing.Point(20, 20)
$box.Size = New-Object System.Drawing.Size(600, 200)
$form.Controls.Add($box)

$button = New-Object System.Windows.Forms.Button
$button.Name = "ClickButton"
$button.Text = "Click Me"
$button.Location = New-Object System.Drawing.Point(20, 250)
$button.Size = New-Object System.Drawing.Size(180, 48)
$form.Controls.Add($button)

$hint = New-Object System.Windows.Forms.Label
$hint.Text = "NT6Bridge test target window"
$hint.AutoSize = $true
$hint.Location = New-Object System.Drawing.Point(220, 265)
$form.Controls.Add($hint)

try { [System.IO.File]::WriteAllText($TextFile, "", $utf8) } catch { }
try { [System.IO.File]::WriteAllText($ClickFile, "", $utf8) } catch { }

$box.Add_TextChanged({
    try { [System.IO.File]::WriteAllText($TextFile, $box.Text, $utf8) } catch { }
})

$button.Add_Click({
    try { [System.IO.File]::AppendAllText($ClickFile, "CLICK`n", $utf8) } catch { }
})

$form.Add_Shown({
    $form.Activate()
    $tbCenter = $box.PointToScreen((New-Object System.Drawing.Point([int]($box.Width / 2), [int]($box.Height / 2))))
    $btnCenter = $button.PointToScreen((New-Object System.Drawing.Point([int]($button.Width / 2), [int]($button.Height / 2))))
    $state = [ordered]@{
        hwnd             = ("0x{0:x}" -f [int64]$form.Handle.ToInt64())
        title            = $form.Text
        pid              = $PID
        textbox_center   = @($tbCenter.X, $tbCenter.Y)
        button_center    = @($btnCenter.X, $btnCenter.Y)
        textbox_top_left = @($box.PointToScreen((New-Object System.Drawing.Point(10, 10))).X, $box.PointToScreen((New-Object System.Drawing.Point(10, 10))).Y)
    }
    try { [System.IO.File]::WriteAllText($StateFile, ($state | ConvertTo-Json -Depth 4), $utf8) } catch { }
})

$form.Add_FormClosed({
    if (-not $script:closedLogged) {
        $script:closedLogged = $true
        try { [System.IO.File]::AppendAllText($ClickFile, "CLOSED`n", $utf8) } catch { }
    }
})

[void][System.Windows.Forms.Application]::Run($form)
