; Hooks of the Tauri NSIS installer: the storage node runs as a Windows
; service, installed (and started) after the files, removed before them.
; The user running the installer becomes the service's owner (the only
; account, besides administrators, allowed to drive it).

!macro NSIS_HOOK_POSTINSTALL
  DetailPrint "Installing the rednet service"
  nsExec::ExecToLog '"$INSTDIR\rednetd.exe" service install'
!macroend

!macro NSIS_HOOK_PREUNINSTALL
  DetailPrint "Removing the rednet service"
  nsExec::ExecToLog '"$INSTDIR\rednetd.exe" service uninstall'
!macroend
