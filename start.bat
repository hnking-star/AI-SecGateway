@echo off
chcp 65001 >nul
set ROOT_DIR=%~dp0

echo [1/2] 启动后端服务 (FastAPI -> http://127.0.0.1:8090)...
start "AI-SecGateway Backend" cmd /k "cd /d %ROOT_DIR%backend && python -m uvicorn main:app --host 0.0.0.0 --port 8090 --reload"

echo [2/2] 启动前端服务 (Vite -> http://127.0.0.1:5173)...
start "AI-SecGateway Frontend" cmd /k "cd /d %ROOT_DIR%frontend && (if not exist node_modules npm install) && npm run dev -- --host 0.0.0.0 --port 5173"

echo.
echo ============================================
echo   AI-SecGateway 已启动
echo   前端控制台: http://127.0.0.1:5173
echo   后端文档:   http://127.0.0.1:8090/docs
echo   默认管理员: sec_admin / admin123
echo ============================================
