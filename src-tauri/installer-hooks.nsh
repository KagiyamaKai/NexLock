!macro NSIS_HOOK_PREFINISHPAGE
  ; Add a clickable Ko-fi link on the installer Finish page
  !define MUI_FINISHPAGE_LINK "Support me on Ko-fi"
  !define MUI_FINISHPAGE_LINK_LOCATION "https://ko-fi.com/kagiyama"
!macroend

!macro NSIS_HOOK_PREINSTALL
  ; Stop running instances so files can be updated cleanly
  nsExec::Exec 'taskkill /IM NEXLOCK.exe /F'
  nsExec::Exec 'taskkill /IM nexlock-agent.exe /F'
!macroend

!macro NSIS_HOOK_POSTINSTALL
  ; Auto-run NEXLOCK silently in the system tray when Windows starts
  WriteRegStr HKCU "Software\Microsoft\Windows\CurrentVersion\Run" "NEXLOCK" '"$INSTDIR\NEXLOCK.exe" --minimized'
  ; Link "Support" in Windows Installed Apps to Ko-fi
  WriteRegStr SHCTX "${UNINSTKEY}" "HelpLink" "https://ko-fi.com/kagiyama"
!macroend

!macro NSIS_HOOK_PREUNINSTALL
  ; Require account authentication (+ MFA, and email code if enabled) before uninstalling.
  ; Exits immediately with 0 if no local account exists yet.
  IfFileExists "$INSTDIR\NEXLOCK.exe" 0 +5
    ExecWait '"$INSTDIR\NEXLOCK.exe" --uninstall-auth' $0
    StrCmp $0 "0" +3
      MessageBox MB_ICONSTOP|MB_OK "Uninstall cancelled: identity verification was not completed."
      Abort
  ; Stop running instances before removing files
  nsExec::Exec 'taskkill /IM NEXLOCK.exe /F'
  nsExec::Exec 'taskkill /IM nexlock-agent.exe /F'
!macroend

!macro NSIS_HOOK_POSTUNINSTALL
  ; Remove Windows startup entries cleanly on uninstall
  DeleteRegValue HKCU "Software\Microsoft\Windows\CurrentVersion\Run" "NEXLOCK"
  DeleteRegValue HKCU "Software\Microsoft\Windows\CurrentVersion\Run" "NEXLOCK Agent"
!macroend
