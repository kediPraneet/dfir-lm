# Running EY-chatAgentX on Windows (no Claude needed)

Three moving parts: **Kaggle** (hosts the model) → **backend** (FastAPI) → **frontend** (Next.js).
Do them in that order.

---

## 0. Install prerequisites (once)
Download + install, ticking "Add to PATH" where offered:
- **Git** — https://git-scm.com/download/win
- **Python 3.10–3.12** — https://www.python.org/downloads/ (check "Add python.exe to PATH")
- **Node.js LTS** — https://nodejs.org/
- **Hayabusa (Windows binary)** — https://github.com/Yamato-Security/hayabusa/releases
  Download the `...-win-x64.zip`, extract it somewhere like `C:\Tools\hayabusa\`, and note the
  full path to the `.exe` (e.g. `C:\Tools\hayabusa\hayabusa-3.x.x-win-x64.exe`). You'll need it below.

Verify in a terminal: `git --version`, `python --version`, `node --version`.

---

## 1. Kaggle — start the model (get a tunnel URL)
1. Create a Kaggle account and **verify your phone** (Settings → Phone Verification) — required to
   enable GPU + Internet.
2. New Notebook → right sidebar **Session options**: Accelerator = **GPU T4 x2**, Internet = **On**.
3. **Cell A** (setup — installs Ollama + cloudflared, starts the server, pulls the model ~3-5 min):
   ```python
   !apt-get -qq update && apt-get -qq install -y zstd
   !curl -fsSL https://ollama.com/install.sh | sh
   !wget -q https://github.com/cloudflare/cloudflared/releases/latest/download/cloudflared-linux-amd64 -O /usr/local/bin/cloudflared && chmod +x /usr/local/bin/cloudflared
   import subprocess, time, os
   os.environ["OLLAMA_HOST"] = "0.0.0.0:11434"
   subprocess.Popen(["ollama", "serve"])
   time.sleep(5)
   !ollama pull gemma3:12b
   ```
   Wait for it to print `success`.
4. **Cell B** (tunnel — leave this cell running the whole time):
   ```python
   !cloudflared tunnel --url http://localhost:11434
   ```
   It prints a URL like `https://random-words-1234.trycloudflare.com`. **Copy it** — that's your
   `OLLAMA_URL`. (It changes every time the session or this cell restarts.)

---

## 2. Get the code
```powershell
git clone https://github.com/kediPraneet/dfir-lm.git
cd dfir-lm
git submodule update --init          # populates the rules\ folder (required)
```

## 3. Backend (FastAPI)
```powershell
python -m venv backend\venv
backend\venv\Scripts\python -m pip install --upgrade pip
backend\venv\Scripts\pip install -r backend\requirements.txt
```

Create the file **`backend\.env`** (it is NOT in the repo). Open Notepad, paste this, edit the two
paths + the tunnel URL, and Save As `backend\.env` (set "Save as type: All Files"):
```
LLM_PROVIDER=local
OLLAMA_URL=https://PASTE-YOUR-KAGGLE-TUNNEL.trycloudflare.com
OLLAMA_MODEL=gemma3:12b
HAYABUSA_BINARY=C:/Tools/hayabusa/hayabusa-3.x.x-win-x64.exe
RULES_DIR=C:/Users/YOU/dfir-lm/rules
```
(Use forward slashes in paths. `RULES_DIR` = the `rules` folder inside your clone.)

Run the backend (keep this terminal open):
```powershell
backend\venv\Scripts\python -m uvicorn backend.main:app --host 127.0.0.1 --port 8000
```
Check it: open http://localhost:8000/health — `binary_exists` and `rules_exist` should be `true`.

## 4. Frontend (Next.js) — new terminal
```powershell
cd dfir-lm\frontend
npm install
npm run dev
```
Open **http://localhost:3000**.

---

## 5. Use it
Click **+** → upload `.evtx` files (or paste a folder path), then ask things like:
"show me the most suspicious events", "how many event id 1", "any high critical event with event id 1",
"why is this critical", "show logon activity".

## Troubleshooting
- **Answers are dumb/slow or "model unavailable":** the Kaggle tunnel died. Re-run Cell A then Cell B,
  copy the NEW URL into `backend\.env` (`OLLAMA_URL`), and restart the backend (Ctrl+C, re-run the
  uvicorn command). Quick check: open `<OLLAMA_URL>/v1/models` in a browser.
- **/health shows `binary_exists: false`:** fix the `HAYABUSA_BINARY` path in `backend\.env`.
- **`rules_exist: false`:** run `git submodule update --init` again in the repo root.
- **Frontend can't reach backend:** make sure the backend is running on port 8000 and you opened
  http://localhost:3000 (CORS is preconfigured for that origin).
- **First message is slow (~15s):** the model is loading into VRAM on Kaggle; subsequent messages are fast.
