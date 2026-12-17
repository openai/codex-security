@echo off
setlocal DisableDelayedExpansion

set "CODEX_SECURITY_MCP_SCRIPT=%~dp0..\mcp\server.mjs"
set "CODEX_SECURITY_MCP_REQUIRE_BACKUP=false"
if "%~1"=="--helper" (
  rem An inherited ERRORLEVEL would shadow the helper exit code.
  set "ERRORLEVEL="
  if "%~2"=="collect-checkmarx" goto collection
  if "%~2"=="snapshot-sqlite" set "CODEX_SECURITY_MCP_REQUIRE_BACKUP=true"
  set "CODEX_SECURITY_MCP_SCRIPT=%~dp0..\mcp\helpers.mjs"
  goto launch
)

rem This process waits for Node and must not keep the installed plugin directory locked.
if "%~d0"=="" (cd /d "%SystemRoot%") else (cd /d "%~d0\")
if errorlevel 1 (
  echo Codex Security could not start: no safe Windows working directory. 1>&2
  exit /b 1
)

:launch
if defined CODEX_MCP_NODE_PATH if exist "%CODEX_MCP_NODE_PATH%" (
  set "CODEX_SECURITY_MCP_NODE=%CODEX_MCP_NODE_PATH%"
  goto run
)
rem WindowsApps can expose a Node path that exists but cannot be executed.
rem Without an explicit override, prefer relocated user-writable runtimes.
set "CODEX_SECURITY_MCP_FIRST_NODE="
if defined LOCALAPPDATA for /d %%D in ("%LOCALAPPDATA%\OpenAI\Codex\runtimes\cua_node\*") do if exist "%%~fD\bin\node.exe" (
  set "CODEX_SECURITY_MCP_NODE=%%~fD\bin\node.exe"
  call :probe && goto run
)
if defined XDG_CACHE_HOME if exist "%XDG_CACHE_HOME%\codex-runtimes\codex-primary-runtime\dependencies\node\bin\node.exe" (
  set "CODEX_SECURITY_MCP_NODE=%XDG_CACHE_HOME%\codex-runtimes\codex-primary-runtime\dependencies\node\bin\node.exe"
  call :probe && goto run
)
if defined USERPROFILE if exist "%USERPROFILE%\.cache\codex-runtimes\codex-primary-runtime\dependencies\node\bin\node.exe" (
  set "CODEX_SECURITY_MCP_NODE=%USERPROFILE%\.cache\codex-runtimes\codex-primary-runtime\dependencies\node\bin\node.exe"
  call :probe && goto run
)
if defined CODEX_BROWSER_USE_NODE_PATH if exist "%CODEX_BROWSER_USE_NODE_PATH%" (
  set "CODEX_SECURITY_MCP_NODE=%CODEX_BROWSER_USE_NODE_PATH%"
  rem Batch shims chain directly and cannot return from a probe.
  if /i "%CODEX_BROWSER_USE_NODE_PATH:~-4%"==".exe" (
    call :probe && goto run
  ) else if not defined CODEX_SECURITY_MCP_FIRST_NODE goto run
)
if defined CODEX_ELECTRON_RESOURCES_PATH if exist "%CODEX_ELECTRON_RESOURCES_PATH%\cua_node\bin\node.exe" (
  set "CODEX_SECURITY_MCP_NODE=%CODEX_ELECTRON_RESOURCES_PATH%\cua_node\bin\node.exe"
  call :probe && goto run
)
if defined CODEX_CLI_PATH for %%I in ("%CODEX_CLI_PATH%") do if exist "%%~dpIcua_node\bin\node.exe" (
  set "CODEX_SECURITY_MCP_NODE=%%~dpIcua_node\bin\node.exe"
  call :probe && goto run
)

rem Keep the original default for helpers without SQLite, away from the checkout PATH.
if defined CODEX_SECURITY_MCP_FIRST_NODE (
  set "CODEX_SECURITY_MCP_NODE=%CODEX_SECURITY_MCP_FIRST_NODE%"
  goto run
)

rem Resolve Node from PATH once and launch that exact executable.
set "CODEX_SECURITY_MCP_SEARCH_PATH=%PATH:"=%"
for %%I in (node.exe) do set "CODEX_SECURITY_MCP_NODE=%%~$CODEX_SECURITY_MCP_SEARCH_PATH:I"
if defined CODEX_SECURITY_MCP_NODE goto run

echo Codex Security could not find a Node runtime. Reinstall or update Codex, or set CODEX_MCP_NODE_PATH to an executable Node runtime. 1>&2
exit /b 127

:probe
rem Keep paths out of CALL's second expansion and leave helper input untouched.
if not defined CODEX_SECURITY_MCP_FIRST_NODE set "CODEX_SECURITY_MCP_FIRST_NODE=%CODEX_SECURITY_MCP_NODE%"
"%CODEX_SECURITY_MCP_NODE%" -e "const s = require('node:sqlite'); if (typeof s.DatabaseSync !== 'function' || (%CODEX_SECURITY_MCP_REQUIRE_BACKUP% && typeof s.backup !== 'function')) process.exitCode = 1" <nul >nul 2>&1
exit /b

:run
rem Direct invocation also chains batch shims without CALL reparsing paths.
"%CODEX_SECURITY_MCP_NODE%" "%CODEX_SECURITY_MCP_SCRIPT%" %*
if "%~1"=="--helper" exit /b %errorlevel%
exit

:collection
echo Use the Checkmarx PowerShell instructions to run mcp/helpers.mjs with a trusted absolute Node.js path. 1>&2
exit /b 1
