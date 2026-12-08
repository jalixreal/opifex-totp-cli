@echo off
chcp 65001 >nul 2>&1
title OPİFEX TOTP CLI
node "%~dp0opifex_totp.js" %*
pause
