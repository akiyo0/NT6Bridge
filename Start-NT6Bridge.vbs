Option Explicit

Dim shell, fs, script, command, arg, status
Set shell = CreateObject("WScript.Shell")
Set fs = CreateObject("Scripting.FileSystemObject")
script = fs.BuildPath(fs.GetParentFolderName(WScript.ScriptFullName), "scripts\start-win10.ps1")
command = """%SystemRoot%\System32\WindowsPowerShell\v1.0\powershell.exe"" -NoProfile -NonInteractive -ExecutionPolicy Bypass -File """ & script & """ -Gui"
For Each arg In WScript.Arguments
    command = command & " """ & Replace(arg, """", "") & """"
Next

' Keep the service supervisor hidden while it waits for the GUI to close.
status = shell.Run(command, 0, True)
If status <> 0 And status <> 2 Then
    MsgBox "Could not start NT6Bridge. Check the launch arguments and scripts folder.", vbCritical, "NT6Bridge"
End If
WScript.Quit status
