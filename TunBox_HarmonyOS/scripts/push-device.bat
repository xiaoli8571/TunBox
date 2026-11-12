@echo off
rem 双击启动：构建 device-debug 签名包并覆盖安装到已连接的真机
rem 无线调试先连：hdc tconn <手机IP>:39933，或传参 push-device.bat -Wireless <手机IP>:39933
powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0push-device.ps1" %*
pause
