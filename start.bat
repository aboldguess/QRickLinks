@echo off
rem Starts QRickLinks on Windows. Options are passed on: start.bat --port 9000 --lan
setlocal
cd /d "%~dp0"
node -e "const [a,b]=process.versions.node.split('.').map(Number);process.exit(a>22||a===22&&b>=18?0:1)" >nul 2>nul
if errorlevel 1 (
  echo QRickLinks needs Node.js 22.18 or newer. Get it from https://nodejs.org and run this again.
  if "%~1"=="" pause
  exit /b 1
)
node -e "const f=require('fs'),t=p=>f.statSync(p).mtimeMs;try{process.exit(t('package-lock.json')>t('node_modules/.package-lock.json')?1:0)}catch{process.exit(1)}"
if errorlevel 1 (
  echo Installing what QRickLinks needs. This only happens the first time and after updates.
  call npm ci --omit=dev --no-audit --no-fund
  if errorlevel 1 exit /b 1
  node -e "const d=new Date();require('fs').utimesSync('node_modules/.package-lock.json',d,d)"
)
node server.ts %*
