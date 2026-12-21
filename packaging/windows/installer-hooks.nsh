; Hooks of the Tauri NSIS installer: the storage node runs as a Windows
; service, installed (and started) after the files, removed before them.
; The user running the installer becomes the service's owner (the only
; account, besides administrators, allowed to drive it).

; An update replaces rednetd.exe and the app: stop the service (net stop
; waits until it has stopped, which takes a few seconds) and close the app
; so that no file is in use. The service is started again after the files.
!macro NSIS_HOOK_PREINSTALL
  DetailPrint "Stopping the rednet service"
  nsExec::ExecToLog 'net stop rednet'
  nsExec::ExecToLog 'taskkill /F /IM rednet-desktop.exe'
  Sleep 1000
!macroend

!macro NSIS_HOOK_POSTINSTALL
  DetailPrint "Installing the rednet service"
  nsExec::ExecToLog '"$INSTDIR\rednetd.exe" service install'
!macroend

!macro NSIS_HOOK_PREUNINSTALL
  DetailPrint "Removing the rednet service"
  nsExec::ExecToLog '"$INSTDIR\rednetd.exe" service uninstall'
!macroend
