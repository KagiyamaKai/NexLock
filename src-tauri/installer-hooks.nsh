!macro NSIS_HOOK_PREINSTALL
  ; Stop running instances so files can be updated cleanly
  nsExec::Exec 'taskkill /IM NEXLOCK.exe /F'
  nsExec::Exec 'taskkill /IM nexlock-agent.exe /F'
!macroend

!macro NSIS_HOOK_POSTINSTALL
  ; Auto-run NEXLOCK silently in the system tray when Windows starts
  WriteRegStr HKCU "Software\Microsoft\Windows\CurrentVersion\Run" "NEXLOCK" '"$INSTDIR\NEXLOCK.exe" --minimized'
!macroend

!macro NSIS_HOOK_PREUNINSTALL
  ; Stop running instances before removing files
  nsExec::Exec 'taskkill /IM NEXLOCK.exe /F'
  nsExec::Exec 'taskkill /IM nexlock-agent.exe /F'
!macroend

!macro NSIS_HOOK_POSTUNINSTALL
  ; Remove Windows startup entries cleanly on uninstall
  DeleteRegValue HKCU "Software\Microsoft\Windows\CurrentVersion\Run" "NEXLOCK"
  DeleteRegValue HKCU "Software\Microsoft\Windows\CurrentVersion\Run" "NEXLOCK Agent"
!macroend
