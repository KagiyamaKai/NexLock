!macro NSIS_HOOK_PREFINISHPAGE
  ; Add a clickable Ko-fi link on the installer Finish page
  !define MUI_FINISHPAGE_LINK "Support me on Ko-fi"
  !define MUI_FINISHPAGE_LINK_LOCATION "https://ko-fi.com/kagiyama"
!macroend

!macro NSIS_HOOK_PREINSTALL
  ; Detect whether this is a fresh install, update, reinstall, or downgrade
  ReadRegStr $0 SHCTX "${UNINSTKEY}" "DisplayVersion"
  ${If} $0 == ""
    DetailPrint "Installing NEXLOCK ${VERSION} (fresh installation)..."
  ${Else}
    nsis_tauri_utils::SemverCompare "${VERSION}" $0
    Pop $1
    ${If} $1 = 1
      DetailPrint "Updating NEXLOCK from $0 to ${VERSION} (preserving account and settings)..."
    ${ElseIf} $1 = 0
      DetailPrint "Reinstalling / repairing NEXLOCK ${VERSION} (preserving account and settings)..."
    ${ElseIf} $1 = -1
      DetailPrint "Downgrading NEXLOCK from $0 to ${VERSION} (preserving account and settings)..."
    ${Else}
      DetailPrint "Updating NEXLOCK ($0 -> ${VERSION})..."
    ${EndIf}
  ${EndIf}

  ; Stop running instances so files can be updated cleanly
  nsExec::Exec 'taskkill /IM NEXLOCK.exe /F'
  nsExec::Exec 'taskkill /IM nexlock-agent.exe /F'
!macroend

!macro NSIS_HOOK_POSTINSTALL
  ; Auto-run NEXLOCK silently in the system tray when Windows starts
  WriteRegStr HKCU "Software\Microsoft\Windows\CurrentVersion\Run" "NEXLOCK" '"$INSTDIR\NEXLOCK.exe" --minimized'
  ; Auto-run the background protection agent at sign-in
  WriteRegStr HKCU "Software\Microsoft\Windows\CurrentVersion\Run" "NEXLOCK Agent" '"$INSTDIR\nexlock-agent.exe"'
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
