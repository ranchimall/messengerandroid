# build.ps1 - assemble a self-contained Windows folder for RanchiMall Messenger.
#
#   .\tools\build.ps1              -> dist\RanchaiMallMessenger\
#
# The result needs no Node install and no terminal: double-click Launch.vbs.

$ErrorActionPreference = 'Stop'

$root = Split-Path -Parent $PSScriptRoot          # peercloud\
$p2p = Join-Path $root 'p2p'
$app = Join-Path $root 'app'
$dist = Join-Path $root 'dist\RanchaiMallMessenger'

Write-Host "source : $root"
Write-Host "output : $dist"

if (Test-Path $dist) { Remove-Item $dist -Recurse -Force }
New-Item -ItemType Directory -Force -Path $dist | Out-Null

# 1. node runtime - one binary, no installer
$nodeExe = (Get-Command node).Source
Copy-Item $nodeExe (Join-Path $dist 'node.exe')
Write-Host "node   : $nodeExe"

# 2. the app (index.html, scripts, css, assets)
robocopy $app (Join-Path $dist 'app') /E /NFL /NDL /NJH /NJS /NP | Out-Null

# 3. the runtime, without dev-only files
$p2pOut = Join-Path $dist 'p2p'
New-Item -ItemType Directory -Force -Path $p2pOut | Out-Null
robocopy $p2p $p2pOut /E /XD test mesh-data .test-tmp _stage /NFL /NDL /NJH /NJS /NP | Out-Null

# 4. appRoot is resolved relative to p2p\ in the packaged layout, so the
#    developer's absolute path must not ship.
@'
{
  "_comment": "Packaged build: the app folder sits next to p2p and is resolved relative to it."
}
'@ | Set-Content (Join-Path $p2pOut 'config.json') -Encoding utf8

# 5. launcher: starts node hidden, waits for readiness, then opens the browser
#    through Windows ShellExecute - not "cmd /c start", which is blocked on
#    some managed machines. node writes app.log itself, so there is no .cmd
#    file and no second security warning.
@'
' RanchiMall Messenger launcher
Set fso = CreateObject("Scripting.FileSystemObject")
Set sh  = CreateObject("WScript.Shell")
here    = fso.GetParentFolderName(WScript.ScriptFullName)
logFile = here & "\app.log"
url     = "http://127.0.0.1:8090/?p2p=1"

' Readiness is checked over HTTP, never by reading a file: a log that is still
' empty used to make ReadAll raise "Input past end of file" (800A003E).
Function IsUp()
  IsUp = False
  On Error Resume Next
  Set http = CreateObject("MSXML2.ServerXMLHTTP.6.0")
  http.setTimeouts 800, 800, 800, 800
  http.open "GET", "http://127.0.0.1:8090/__p2p/status", False
  http.send
  If Err.Number = 0 Then
    If http.status = 200 Then IsUp = True
  End If
  Err.Clear
  On Error GoTo 0
End Function

' Already running? Just open the window.
If IsUp() Then
  sh.Run url, 1, False
  WScript.Quit
End If

' Start node directly - there is no .cmd file, so Windows shows only one
' security prompt for this script instead of a second one mid-launch.
sh.CurrentDirectory = here
sh.Run """" & here & "\node.exe"" """ & here & "\p2p\start.js"" --no-open", 0, False

ready = False
For i = 1 To 60
  WScript.Sleep 500
  If IsUp() Then
    ready = True
    Exit For
  End If
Next

If Not ready Then
  txt = "(no log yet)"
  On Error Resume Next
  If fso.FileExists(logFile) Then txt = fso.OpenTextFile(logFile, 1).ReadAll
  On Error GoTo 0
  MsgBox "The app did not start." & vbCrLf & vbCrLf & _
         "Log: " & logFile & vbCrLf & vbCrLf & Left(txt, 900), _
         16, "RanchiMall Messenger"
  WScript.Quit
End If

' ShellExecute: opens whatever the user's default browser is.
On Error Resume Next
sh.Run url, 1, False
If Err.Number <> 0 Then
  Err.Clear
  sh.Run "explorer.exe """ & url & """", 1, False
  If Err.Number <> 0 Then
    MsgBox "The app is running, but the browser could not be opened." & vbCrLf & vbCrLf & _
           "Open this address manually:" & vbCrLf & url, 48, "RanchiMall Messenger"
  End If
End If
On Error GoTo 0
'@ | Set-Content (Join-Path $dist 'Launch.vbs') -Encoding ascii

# 5a2. visible launcher for debugging
@'
@echo off
cd /d "%~dp0"
"%~dp0node.exe" "%~dp0p2p\start.js"
pause
'@ | Set-Content (Join-Path $dist 'Debug.bat') -Encoding ascii

# 5b. launcher that stops the background process (start.js writes .pid)
@'
' RanchiMall Messenger - stop
' Asks the local app to shut down; falls back to killing the recorded PID.
Set fso = CreateObject("Scripting.FileSystemObject")
Set sh  = CreateObject("WScript.Shell")
here = fso.GetParentFolderName(WScript.ScriptFullName)

port = "8090"
cfg = here & "\p2p\config.json"

On Error Resume Next
Set http = CreateObject("MSXML2.ServerXMLHTTP.6.0")
http.open "GET", "http://127.0.0.1:" & port & "/__p2p/quit", False
http.send
quitOk = (Err.Number = 0)
On Error GoTo 0

If Not quitOk Then
  pidFile = here & "\.pid"
  If fso.FileExists(pidFile) Then
    pid = Trim(fso.OpenTextFile(pidFile, 1).ReadAll)
    If Len(pid) > 0 Then sh.Run "taskkill /PID " & pid & " /F", 0, True
  End If
End If

If fso.FileExists(here & "\.pid") Then fso.DeleteFile here & "\.pid"
'@ | Set-Content (Join-Path $dist 'Stop.vbs') -Encoding ascii

# 6. no docs in the package: README.md / README.txt ship in the repo, not to
#    end users. Remove the copy that arrived with the p2p folder.
Remove-Item (Join-Path $p2pOut 'README.md') -Force -ErrorAction SilentlyContinue

$size = [math]::Round(((Get-ChildItem $dist -Recurse -File | Measure-Object Length -Sum).Sum / 1MB), 0)
Write-Host "done   : $dist  ($size MB)"

$zip = Join-Path $root 'dist\RanchaiMallMessenger-win.zip'
if (Test-Path $zip) { Remove-Item $zip -Force }
Compress-Archive -Path (Join-Path $dist '*') -DestinationPath $zip -CompressionLevel Optimal
Write-Host "zip    : $zip  ($([math]::Round((Get-Item $zip).Length / 1MB, 0)) MB)"
