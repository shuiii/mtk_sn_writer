@echo off
rem 用 C:\Python311（带 tkinter）重新打包 CLI + GUI 单文件 exe 到 dist\
setlocal
cd /d "%~dp0"
set PY=C:\Python311\python.exe

%PY% -m PyInstaller --noconfirm --clean --onefile --windowed --name mtk_sn_gui ^
  --workpath build\gui --specpath build --distpath dist ^
  --hidden-import serial.tools.list_ports --exclude-module unittest --exclude-module tests ^
  mtk_sn_gui.py || exit /b 1

%PY% -m PyInstaller --noconfirm --clean --onefile --console --name mtk_sn_cli ^
  --workpath build\cli --specpath build --distpath dist ^
  --hidden-import serial.tools.list_ports --exclude-module unittest --exclude-module tests ^
  --exclude-module tkinter mtk_sn_cli.py || exit /b 1

echo.
echo Built: dist\mtk_sn_gui.exe  dist\mtk_sn_cli.exe
endlocal
