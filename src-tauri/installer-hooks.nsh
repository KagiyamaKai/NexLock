; Apply GDI HALFTONE bitmap downscaling to installer sidebar & header images so
; high-DPI Windows scaling stays sharp instead of nearest-neighbor pixelated.
!define MUI_CUSTOMFUNCTION_GUIINIT NexlockGuiInit
!define MUI_PAGE_CUSTOMFUNCTION_SHOW NexlockSidebarShow

; Replace the bitmap on STATIC control $0 with a HALFTONE-scaled copy of BMP $1.
Function NexlockSetHalftoneBitmap
  Exch $1 ; path
  Exch
  Exch $0 ; hwnd
  Push $2
  Push $3
  Push $4
  Push $5
  Push $6
  Push $7
  Push $8
  Push $9
  Push $R0
  Push $R1
  Push $R2
  Push $R3
  Push $R4

  System::Call 'USER32::LoadImage(p0, tr1, i0, i0, i0, i0x10) p.r2'
  ${If} $2 P= 0
    Goto done
  ${EndIf}

  System::Call '*(i,i,i,i) p.r3'
  System::Call 'USER32::GetClientRect(pr0, pr3)'
  System::Call '*$3(i,i,i.r4,i.r5)'
  System::Free $3
  ${If} $4 <= 0
  ${OrIf} $5 <= 0
    System::Call 'GDI32::DeleteObject(pr2)'
    Goto done
  ${EndIf}

  ; NSIS runs as 32-bit x86 (`Target x86-unicode`), where sizeof(BITMAP) = 24.
  System::Call '*(i,i,i,i,i,p) p.r6'
  System::Call 'GDI32::GetObject(pr2, i24, pr6)'
  System::Call '*$6(i,i.r7,i.r8)'
  System::Free $6
  ${If} $7 <= 0
  ${OrIf} $8 <= 0
    System::Call 'GDI32::DeleteObject(pr2)'
    Goto done
  ${EndIf}

  System::Call 'USER32::GetDC(pr0) p.r9'
  System::Call 'GDI32::CreateCompatibleDC(pr9) p.R0'
  System::Call 'GDI32::CreateCompatibleDC(pr9) p.R1'
  System::Call 'GDI32::CreateCompatibleBitmap(pr9, ir4, ir5) p.R2'
  System::Call 'USER32::ReleaseDC(pr0, pr9)'

  System::Call 'GDI32::SelectObject(pR0, pr2) p.R3'
  System::Call 'GDI32::SelectObject(pR1, pR2) p.R4'
  System::Call 'GDI32::SetStretchBltMode(pR1, i4)'
  System::Call 'GDI32::SetBrushOrgEx(pR1, i0, i0, p0)'
  System::Call 'GDI32::StretchBlt(pR1, i0, i0, ir4, ir5, pR0, i0, i0, ir7, ir8, i0x00CC0020)'
  System::Call 'GDI32::SelectObject(pR0, pR3)'
  System::Call 'GDI32::SelectObject(pR1, pR4)'
  System::Call 'GDI32::DeleteDC(pR0)'
  System::Call 'GDI32::DeleteDC(pR1)'
  System::Call 'GDI32::DeleteObject(pr2)'

  SendMessage $0 ${STM_SETIMAGE} ${IMAGE_BITMAP} $R2 $R3
  ${If} $R3 P<> 0
    System::Call 'GDI32::DeleteObject(pR3)'
  ${EndIf}

  done:
  Pop $R4
  Pop $R3
  Pop $R2
  Pop $R1
  Pop $R0
  Pop $9
  Pop $8
  Pop $7
  Pop $6
  Pop $5
  Pop $4
  Pop $3
  Pop $2
  Pop $0
  Pop $1
FunctionEnd

Function NexlockGuiInit
  GetDlgItem $0 $HWNDPARENT 1046
  ${If} $0 P<> 0
  ${AndIf} ${FileExists} "$PLUGINSDIR\modern-header.bmp"
    Push $0
    Push "$PLUGINSDIR\modern-header.bmp"
    Call NexlockSetHalftoneBitmap
  ${EndIf}
FunctionEnd

Function NexlockSidebarShow
  FindWindow $1 "#32770" "" $HWNDPARENT
  ${If} $1 P<> 0
    FindWindow $0 "STATIC" "" $1
    ${If} $0 P<> 0
    ${AndIf} ${FileExists} "$PLUGINSDIR\modern-wizard.bmp"
      Push $0
      Push "$PLUGINSDIR\modern-wizard.bmp"
      Call NexlockSetHalftoneBitmap
    ${EndIf}
  ${EndIf}
FunctionEnd

!macro NSIS_HOOK_PREFINISHPAGE
  ; Apply HALFTONE scaling on the Finish page sidebar as well
  !define MUI_PAGE_CUSTOMFUNCTION_SHOW NexlockSidebarShow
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

  ; Stop running guard service (if installed) before updating files
  nsExec::Exec 'sc query NEXLOCKGuard'
  Pop $2
  ${If} $2 = 0
    IfFileExists "$INSTDIR\NEXLOCK.exe" 0 +2
      ExecWait '"$INSTDIR\NEXLOCK.exe" --stop-guard-service'
  ${EndIf}

  ; Stop running instances simultaneously so the mutual watchdog does not respawn
  nsExec::Exec 'taskkill /F /IM NEXLOCK.exe /IM nexlock-agent.exe'
!macroend

!macro NSIS_HOOK_POSTINSTALL
  ; Auto-run NEXLOCK silently in the system tray when Windows starts
  WriteRegStr HKCU "Software\Microsoft\Windows\CurrentVersion\Run" "NEXLOCK" '"$INSTDIR\NEXLOCK.exe" --minimized'
  ; Auto-run the background protection agent at sign-in
  WriteRegStr HKCU "Software\Microsoft\Windows\CurrentVersion\Run" "NEXLOCK Agent" '"$INSTDIR\nexlock-agent.exe"'
  ; Link "Support" in Windows Installed Apps to Ko-fi
  WriteRegStr SHCTX "${UNINSTKEY}" "HelpLink" "https://ko-fi.com/kagiyama"
  ; Restart guard service if installed prior to update
  nsExec::Exec 'sc query NEXLOCKGuard'
  Pop $2
  ${If} $2 = 0
    ExecWait '"$INSTDIR\NEXLOCK.exe" --start-guard-service'
  ${EndIf}
!macroend

!macro NSIS_HOOK_PREUNINSTALL
  ; Require account authentication (+ MFA, and email code if enabled) before uninstalling.
  ; Exits immediately with 0 if no local account exists yet.
  IfFileExists "$INSTDIR\NEXLOCK.exe" 0 +5
    ExecWait '"$INSTDIR\NEXLOCK.exe" --uninstall-auth' $0
    StrCmp $0 "0" +3
      MessageBox MB_ICONSTOP|MB_OK "Uninstall cancelled: identity verification was not completed."
      Abort
  ; Remove guard service cleanly (triggers UAC if installed) before file removal
  nsExec::Exec 'sc query NEXLOCKGuard'
  Pop $2
  ${If} $2 = 0
    ExecWait '"$INSTDIR\NEXLOCK.exe" --remove-guard-service'
  ${EndIf}
  ; Stop running instances simultaneously before removing files
  nsExec::Exec 'taskkill /F /IM NEXLOCK.exe /IM nexlock-agent.exe'
!macroend

!macro NSIS_HOOK_POSTUNINSTALL
  ; Remove Windows startup entries cleanly on uninstall
  DeleteRegValue HKCU "Software\Microsoft\Windows\CurrentVersion\Run" "NEXLOCK"
  DeleteRegValue HKCU "Software\Microsoft\Windows\CurrentVersion\Run" "NEXLOCK Agent"
  nsExec::Exec 'schtasks /Delete /TN "NEXLOCK Agent (Elevated)" /F'
!macroend
