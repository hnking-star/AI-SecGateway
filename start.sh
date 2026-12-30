#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "$0")" && pwd)"
BACKEND_PID=""
FRONTEND_PID=""

cleanup() {
  echo ""
  echo "[AI-SecGateway] 正在停止前后端服务..."
  [ -n "$FRONTEND_PID" ] && kill "$FRONTEND_PID" 2>/dev/null || true
  [ -n "$BACKEND_PID" ] && kill "$BACKEND_PID" 2>/dev/null || true
  exit 0
}
trap cleanup INT TERM

echo "[1/2] 启动后端服务 (FastAPI -> http://127.0.0.1:8090)..."
(
  cd "$ROOT_DIR/backend"
  python3 -m uvicorn main:app --host 0.0.0.0 --port 8090 --reload
) &
BACKEND_PID=$!

echo "[2/2] 启动前端服务 (Vite -> http://127.0.0.1:5173)..."
(
  cd "$ROOT_DIR/frontend"
  [ -d node_modules ] || npm install
  npm run dev -- --host 0.0.0.0 --port 5173
) &
FRONTEND_PID=$!

echo ""
echo "============================================"
echo "  AI-SecGateway 已启动（按 Ctrl+C 一键停止）"
echo "  前端控制台: http://127.0.0.1:5173"
echo "  后端文档:   http://127.0.0.1:8090/docs"
echo "  默认管理员: sec_admin / admin123"
echo "============================================"

wait
