; Run the desktop and its bundled Python service together without installing them.
Unicode true
RequestExecutionLevel user
SilentInstall silent
AutoCloseWindow true
SetCompressor /SOLID lzma
Name "Local AI Bridge"
Icon "..\desktop\src-tauri\icons\icon.ico"
OutFile "..\dist\Local AI Bridge_${VERSION}_x64-portable.exe"
VIProductVersion "${VERSION}.0"
VIAddVersionKey "ProductName" "Local AI Bridge"
VIAddVersionKey "FileDescription" "Local AI Bridge (portable)"
VIAddVersionKey "FileVersion" "${VERSION}"
VIAddVersionKey "LegalCopyright" "Local AI Bridge"

Section
  ; NSIS manages and cleans the temporary directory after ExecWait returns.
  InitPluginsDir
  SetOutPath "$PLUGINSDIR"
  File "..\desktop\src-tauri\target\release\local-ai-bridge.exe"
  SetOutPath "$PLUGINSDIR\lab-service"
  File /r "..\desktop\src-tauri\build\lab-service\*"
  SetOutPath "$PLUGINSDIR"
  ClearErrors
  ExecWait '"$PLUGINSDIR\local-ai-bridge.exe"' $0
  IfErrors failed
  SetErrorLevel $0
  Goto done
failed:
  MessageBox MB_ICONSTOP "Could not start Local AI Bridge from the Windows temporary folder."
  SetErrorLevel 1
done:
  SetOutPath "$TEMP"
SectionEnd
