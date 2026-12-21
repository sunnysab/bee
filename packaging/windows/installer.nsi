; 使用 NSIS 3 的 Unicode 编译器。两个产品独立安装，互不覆盖。
Unicode true
RequestExecutionLevel admin
ManifestSupportedOS all
!include "MUI2.nsh"
!include "x64.nsh"
!include "LogicLib.nsh"

!ifdef APIARY
  !define PRODUCT "Apiary"
  !define EXE "apiary.exe"
  !define PACKAGE "apiary"
  !ifndef INPUT_DIR
    !define INPUT_DIR "..\..\apps\apiary\src-tauri\target\x86_64-pc-windows-msvc\release"
  !endif
!else
  !define PRODUCT "Bee"
  !define EXE "bee.exe"
  !define PACKAGE "bee-cli"
  !ifndef INPUT_DIR
    !define INPUT_DIR "..\..\target\x86_64-pc-windows-msvc\release"
  !endif
!endif
!ifndef OUTPUT_DIR
  !define OUTPUT_DIR "${INPUT_DIR}"
!endif
!if ! /FileExists "${INPUT_DIR}\${EXE}"
  !error "缺少 Windows x64 发布产物 ${INPUT_DIR}\${EXE}，请先构建对应产品。"
!endif
!define UNINSTALL_KEY "Software\Microsoft\Windows\CurrentVersion\Uninstall\${PACKAGE}"
Name "${PRODUCT}"
OutFile "${OUTPUT_DIR}\${PACKAGE}-windows-x64-setup.exe"
InstallDir "$PROGRAMFILES64\${PRODUCT}"
SetCompressor /SOLID lzma
ShowInstDetails show
ShowUninstDetails show
!insertmacro MUI_PAGE_INSTFILES
!insertmacro MUI_UNPAGE_CONFIRM
!insertmacro MUI_UNPAGE_INSTFILES
!insertmacro MUI_LANGUAGE "SimpChinese"

Function .onInit
  ${IfNot} ${RunningX64}
    MessageBox MB_ICONSTOP|MB_OK "需要 64 位 Windows。" /SD IDOK
    Abort
  ${EndIf}
  SetRegView 64
  SetShellVarContext all
  StrCpy $INSTDIR "$PROGRAMFILES64\${PRODUCT}"
FunctionEnd

Section "${PRODUCT}"
  !ifndef APIARY
    ; 升级前只停止指向当前安装目录的本产品服务，并记录需要恢复的实例。
    InitPluginsDir
    SetOutPath "$PLUGINSDIR"
    File "bee-services.ps1"
    nsExec::ExecToStack 'powershell.exe -NoProfile -ExecutionPolicy Bypass -File "$PLUGINSDIR\bee-services.ps1" stop "$INSTDIR\${EXE}" "$PLUGINSDIR\running-services.txt"'
    Pop $0
    Pop $1
    ${If} $0 != "0"
      MessageBox MB_ICONSTOP|MB_OK "无法停止正在运行的 Bee 服务：$1" /SD IDOK
      SetErrorLevel 1
      Abort
    ${EndIf}
  !endif
  ClearErrors
  SetOutPath "$INSTDIR"
  ; 不在文件占用时跳过更新，避免将旧版本登记成新版本。
  SetOverwrite try
  File "${INPUT_DIR}\${EXE}"
  IfErrors failed
  File "..\..\LICENSE"
  IfErrors failed
  !ifndef APIARY
    File "${INPUT_DIR}\THIRD-PARTY"
    IfErrors failed
  !endif
  WriteUninstaller "$INSTDIR\Uninstall.exe"
  IfErrors failed
  WriteRegStr HKLM "${UNINSTALL_KEY}" "DisplayName" "${PRODUCT}"
  WriteRegStr HKLM "${UNINSTALL_KEY}" "DisplayIcon" "$INSTDIR\${EXE}"
  WriteRegStr HKLM "${UNINSTALL_KEY}" "InstallLocation" "$INSTDIR"
  WriteRegStr HKLM "${UNINSTALL_KEY}" "UninstallString" '$\"$INSTDIR\Uninstall.exe$\"'
  WriteRegStr HKLM "${UNINSTALL_KEY}" "QuietUninstallString" '$\"$INSTDIR\Uninstall.exe$\" /S'
  WriteRegDWORD HKLM "${UNINSTALL_KEY}" "NoModify" 1
  WriteRegDWORD HKLM "${UNINSTALL_KEY}" "NoRepair" 1
  !ifdef APIARY
    CreateShortcut "$SMPROGRAMS\Apiary.lnk" "$INSTDIR\${EXE}"
  !endif
  IfErrors failed
  !ifndef APIARY
    ; 替换完成后恢复升级前正在运行的实例；启动失败不回滚已写入的程序文件。
    nsExec::ExecToStack 'powershell.exe -NoProfile -ExecutionPolicy Bypass -File "$PLUGINSDIR\bee-services.ps1" start "$INSTDIR\${EXE}" "$PLUGINSDIR\running-services.txt"'
    Pop $2
    Pop $3
    ${If} $2 != "0"
      MessageBox MB_ICONEXCLAMATION|MB_OK "Bee 程序已更新，但部分服务未能重新启动：$3" /SD IDOK
      DetailPrint "service restart failed: $3"
    ${EndIf}
  !endif
  Goto done
  failed:
    MessageBox MB_ICONSTOP|MB_OK "安装失败，请关闭 ${PRODUCT} 并检查目录权限。" /SD IDOK
    SetErrorLevel 1
    Abort
  done:
  !ifndef APIARY
    RMDir /r "$PLUGINSDIR"
  !endif
SectionEnd

Section "Uninstall"
  SetRegView 64
  SetShellVarContext all
  StrCpy $INSTDIR "$PROGRAMFILES64\${PRODUCT}"
  !ifndef APIARY
    ; 停止并移除本安装目录对应的 Bee 服务，保留用户配置、身份和状态。
    InitPluginsDir
    SetOutPath "$PLUGINSDIR"
    File "bee-services.ps1"
    nsExec::ExecToStack 'powershell.exe -NoProfile -ExecutionPolicy Bypass -File "$PLUGINSDIR\bee-services.ps1" uninstall "$INSTDIR\${EXE}"'
    Pop $0
    Pop $1
    ${If} $0 != "0"
      MessageBox MB_ICONSTOP|MB_OK "无法停止或移除 Bee 服务：$1" /SD IDOK
      SetErrorLevel 1
      Abort
    ${EndIf}
  !endif
  ClearErrors
  Delete "$INSTDIR\${EXE}"
  ${If} ${Errors}
    MessageBox MB_ICONSTOP|MB_OK "请先关闭 ${PRODUCT} 再卸载。" /SD IDOK
    SetErrorLevel 1
    Abort
  ${EndIf}
  !ifdef APIARY
    Delete "$SMPROGRAMS\Apiary.lnk"
    IfErrors cleanup_failed
  !endif
  IfFileExists "$INSTDIR\LICENSE" 0 +3
  Delete "$INSTDIR\LICENSE"
  IfErrors cleanup_failed
  !ifndef APIARY
    IfFileExists "$INSTDIR\THIRD-PARTY" 0 +3
    Delete "$INSTDIR\THIRD-PARTY"
    IfErrors cleanup_failed
  !endif
  DeleteRegKey HKLM "${UNINSTALL_KEY}"
  IfErrors cleanup_failed
  Delete "$INSTDIR\Uninstall.exe"
  ; 只移除空目录，不删除身份、成员配置或其他用户文件。
  RMDir "$INSTDIR"
  Goto cleanup_done
  cleanup_failed:
    MessageBox MB_ICONSTOP|MB_OK "无法移除许可文件、快捷方式或卸载登记，请检查权限后重试。" /SD IDOK
    SetErrorLevel 1
    Abort
  cleanup_done:
  !ifndef APIARY
    RMDir /r "$PLUGINSDIR"
  !endif
SectionEnd
