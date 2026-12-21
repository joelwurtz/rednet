; Hooks of the Tauri NSIS installer: the storage node runs as a Windows
; service, installed (and started) after the files, removed before them.
; The user running the installer becomes the service's owner (the only
; account, besides administrators, allowed to drive it).

; An update replaces rednetd.exe: stop the service first so the file is
; not in use (it is started again after the files).
!macro NSIS_HOOK_PREINSTALL
  DetailPrint "Stopping the rednet service"
  nsExec::ExecToLog 'sc.exe stop rednet'
  Sleep 3000
!macroend

!macro NSIS_HOOK_POSTINSTALL
  DetailPrint "Installing the rednet service"
  nsExec::ExecToLog '"$INSTDIR\rednetd.exe" service install'
!macroend

!macro NSIS_HOOK_PREUNINSTALL
  DetailPrint "Removing the rednet service"
  nsExec::ExecToLog '"$INSTDIR\rednetd.exe" service uninstall'
!macroend
