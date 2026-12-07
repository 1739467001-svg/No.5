#!/bin/bash
cd "$(dirname "$0")/trustgate/backend"
if [ ! -f ".venv_tg/bin/uvicorn" ]; then
  python3 -m venv .venv_tg
  source .venv_tg/bin/activate
  pip install --upgrade pip
  PYO3_USE_ABI3_FORWARD_COMPATIBILITY=1 pip install --prefer-binary -r requirements.txt
else
  source .venv_tg/bin/activate
fi
echo "启动成功！请在浏览器打开：http://127.0.0.1:8080"
(sleep 1.5 && open "http://127.0.0.1:8080") &
python -m uvicorn app.main:app --host 127.0.0.1 --port 8080
