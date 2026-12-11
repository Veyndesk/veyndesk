; Veyndesk installer hooks (per-machine install, see tauri.conf.json).
;
; * Windows Firewall rule for the app (direct connections, LAN server).
; * Optional, OFF by default: "unattended access", i.e. the "Veyndesk" service (LocalSystem). It
;   runs the host as SYSTEM in the user's session so the UAC prompt and the lock / login screen
;   can be seen and used remotely, and it runs from boot, before anyone logs in. With the
;   service installed the app is only the UI (see crates/service); without it the app runs the
;   host itself, as portable installs do.
;
;   Interactive install: a Yes/No question, "No" by default (kept as the default answer when
;   re-run if it was enabled before). Silent / passive install: enabled only with /UNATTENDED,
;   or kept if it was already enabled (updates). The choice is remembered in
;   HKLM\Software\Veyndesk "UnattendedAccess".

!include LogicLib.nsh

!define VEYNDESK_KEY "Software\Veyndesk"
!define VEYNDESK_SAS_KEY "SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System"

Var VeyndeskUnattended

!define VEYNDESK_QUESTION "Enable unattended access?$\r$\n$\r$\nThis lets people you give the permanent password to see and control the Windows login screen and administrator (UAC) prompts. It installs a Windows service that runs from startup, before anyone signs in, including the built-in LAN server.$\r$\n$\r$\nLeave it off if you only need help while you are at this PC. You can change this by running the installer again."

!macro VEYNDESK_STOP_SERVICE
  nsExec::ExecToLog 'sc.exe stop Veyndesk'
  Pop $0
  Sleep 2000
  ; the worker dies with the service; make sure nothing keeps the .exe locked
  nsExec::Exec 'taskkill /F /IM veyndesk-service.exe'
  Pop $0
!macroend

; Turn unattended access on: lock the data folder, copy the user's config, allow SendSAS,
; create and start the service.
!macro VEYNDESK_ENABLE_SERVICE
  ReadEnvStr $0 APPDATA
  ReadEnvStr $1 ProgramData

  ; %ProgramData% lets every user read new folders. Lock %ProgramData%\Veyndesk to SYSTEM
  ; (S-1-5-18) and Administrators (S-1-5-32-544) BEFORE anything is copied into it. SIDs, not
  ; names: group names are localized ("Administradores", ...).
  CreateDirectory "$1\Veyndesk"
  nsExec::ExecToLog 'icacls "$1\Veyndesk" /inheritance:r /grant:r *S-1-5-18:(OI)(CI)F *S-1-5-32-544:(OI)(CI)F'
  Pop $2
  ${If} $2 == 0
    ; Whatever was already inside now only inherits the locked-down entries.
    nsExec::ExecToLog 'icacls "$1\Veyndesk\*" /reset /T /C /Q'
    Pop $2
    ; Keep this PC's ID and settings: copy the installing user's config the first time.
    ${IfNot} ${FileExists} "$1\Veyndesk\host.json"
    ${AndIf} ${FileExists} "$0\Veyndesk\host.json"
      CreateDirectory "$1\Veyndesk\server"
      CopyFiles /SILENT "$0\Veyndesk\host.json" "$1\Veyndesk"
      CopyFiles /SILENT "$0\Veyndesk\server\*.*" "$1\Veyndesk\server"
    ${EndIf}
  ${Else}
    ; Never copy secrets into a folder we could not lock. The service starts with a new config.
    DetailPrint "Veyndesk: could not restrict $1\Veyndesk (icacls exit code $2); settings not copied"
  ${EndIf}

  SetRegView 64
  ; Allow services to raise Ctrl+Alt+Del (SendSAS). 1 = services, 3 = services and Ease of
  ; Access. Remember the previous value once ("none" = not set), to restore it on uninstall.
  ClearErrors
  ReadRegStr $2 HKLM "${VEYNDESK_KEY}" "PrevSoftwareSASGeneration"
  ${If} ${Errors}
    ClearErrors
    ReadRegDWORD $2 HKLM "${VEYNDESK_SAS_KEY}" "SoftwareSASGeneration"
    ${If} ${Errors}
      StrCpy $2 "none"
    ${EndIf}
    WriteRegStr HKLM "${VEYNDESK_KEY}" "PrevSoftwareSASGeneration" "$2"
  ${EndIf}
  ReadRegDWORD $2 HKLM "${VEYNDESK_SAS_KEY}" "SoftwareSASGeneration"
  ${If} $2 != 1
  ${AndIf} $2 != 3
    WriteRegDWORD HKLM "${VEYNDESK_SAS_KEY}" "SoftwareSASGeneration" 1
  ${EndIf}
  WriteRegDWORD HKLM "${VEYNDESK_KEY}" "UnattendedAccess" 1
  SetRegView lastused

  nsExec::Exec 'netsh advfirewall firewall delete rule name="Veyndesk service"'
  Pop $2
  nsExec::Exec 'netsh advfirewall firewall add rule name="Veyndesk service" dir=in action=allow program="$INSTDIR\veyndesk-service.exe" enable=yes profile=any'
  Pop $2

  ; (Re)create the service; on upgrade "create" fails and "config" updates the path.
  nsExec::ExecToLog 'sc.exe create Veyndesk binPath= "\"$INSTDIR\veyndesk-service.exe\" --service" start= auto DisplayName= "Veyndesk"'
  Pop $2
  nsExec::ExecToLog 'sc.exe config Veyndesk binPath= "\"$INSTDIR\veyndesk-service.exe\" --service" start= auto'
  Pop $2
  nsExec::ExecToLog 'sc.exe description Veyndesk "Veyndesk unattended access: lets remote sessions see and use the login screen and administrator (UAC) prompts."'
  Pop $2
  nsExec::ExecToLog 'sc.exe failure Veyndesk reset= 86400 actions= restart/5000/restart/5000/restart/30000'
  Pop $2
  nsExec::ExecToLog 'sc.exe start Veyndesk'
  Pop $2
!macroend

; Turn unattended access off: remove the service and put SoftwareSASGeneration back.
; %ProgramData%\Veyndesk (ID, settings, logs) is kept, like the per-user config.
!macro VEYNDESK_DISABLE_SERVICE
  nsExec::Exec 'sc.exe query Veyndesk'
  Pop $2
  ${If} $2 == 0
    !insertmacro VEYNDESK_STOP_SERVICE
    nsExec::ExecToLog 'sc.exe delete Veyndesk'
    Pop $2
  ${EndIf}
  nsExec::Exec 'netsh advfirewall firewall delete rule name="Veyndesk service"'
  Pop $2

  SetRegView 64
  ClearErrors
  ReadRegStr $2 HKLM "${VEYNDESK_KEY}" "PrevSoftwareSASGeneration"
  ${IfNot} ${Errors}
    ${If} $2 == "none"
      DeleteRegValue HKLM "${VEYNDESK_SAS_KEY}" "SoftwareSASGeneration"
    ${Else}
      WriteRegDWORD HKLM "${VEYNDESK_SAS_KEY}" "SoftwareSASGeneration" $2
    ${EndIf}
    DeleteRegValue HKLM "${VEYNDESK_KEY}" "PrevSoftwareSASGeneration"
  ${EndIf}
  DeleteRegValue HKLM "${VEYNDESK_KEY}" "UnattendedAccess"
  DeleteRegKey /ifempty HKLM "${VEYNDESK_KEY}"
  SetRegView lastused
!macroend

!macro NSIS_HOOK_PREINSTALL
  ; upgrade: a running service would lock veyndesk-service.exe
  !insertmacro VEYNDESK_STOP_SERVICE
!macroend

!macro NSIS_HOOK_POSTINSTALL
  ; remove the firewall rule created by installs from before the rename
  nsExec::Exec 'netsh advfirewall firewall delete rule name="VeloDesk"'
  Pop $0
  nsExec::Exec 'netsh advfirewall firewall delete rule name="Veyndesk"'
  Pop $0
  nsExec::Exec 'netsh advfirewall firewall add rule name="Veyndesk" dir=in action=allow program="$INSTDIR\Veyndesk.exe" enable=yes profile=any'
  Pop $0

  ; Unattended access: off unless chosen (see the top of this file).
  SetRegView 64
  ClearErrors
  ReadRegDWORD $VeyndeskUnattended HKLM "${VEYNDESK_KEY}" "UnattendedAccess"
  ${If} ${Errors}
    StrCpy $VeyndeskUnattended 0
  ${EndIf}
  SetRegView lastused
  ${GetParameters} $0
  ClearErrors
  ${GetOptions} $0 "/UNATTENDED" $1
  ${IfNot} ${Errors}
    StrCpy $VeyndeskUnattended 1
  ${ElseIfNot} ${Silent}
  ${AndIf} $PassiveMode <> 1
    ; "No" is the default button, unless it was already enabled.
    ${If} $VeyndeskUnattended = 1
      ${If} ${Cmd} `MessageBox MB_YESNO|MB_ICONQUESTION|MB_DEFBUTTON1 "${VEYNDESK_QUESTION}" IDYES`
        StrCpy $VeyndeskUnattended 1
      ${Else}
        StrCpy $VeyndeskUnattended 0
      ${EndIf}
    ${Else}
      ${If} ${Cmd} `MessageBox MB_YESNO|MB_ICONQUESTION|MB_DEFBUTTON2 "${VEYNDESK_QUESTION}" IDYES`
        StrCpy $VeyndeskUnattended 1
      ${Else}
        StrCpy $VeyndeskUnattended 0
      ${EndIf}
    ${EndIf}
  ${EndIf}

  ${If} $VeyndeskUnattended = 1
    !insertmacro VEYNDESK_ENABLE_SERVICE
  ${Else}
    ; Not chosen (or turned off on re-install): make sure no service is left behind.
    !insertmacro VEYNDESK_DISABLE_SERVICE
  ${EndIf}
!macroend

!macro NSIS_HOOK_PREUNINSTALL
  ${If} $UpdateMode = 1
    ; The updater runs the old uninstaller before the new installer: keep the service and the
    ; user's choice, only stop it so its files can be replaced.
    !insertmacro VEYNDESK_STOP_SERVICE
  ${Else}
    !insertmacro VEYNDESK_DISABLE_SERVICE
  ${EndIf}
!macroend

!macro NSIS_HOOK_POSTUNINSTALL
  nsExec::Exec 'netsh advfirewall firewall delete rule name="Veyndesk"'
  Pop $0
!macroend
