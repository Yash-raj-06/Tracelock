"""One-command demo bootstrap. Uses an isolated environment next to the project."""
import os
from pathlib import Path
import subprocess
import sys
import venv

root = Path(__file__).resolve().parent
env = root / ".venv"
python = env / ("Scripts/python.exe" if os.name == "nt" else "bin/python")
if not python.exists():
    venv.create(env, with_pip=True)
deps = root / "requirements.txt"
marker = env / ".installed"
if not marker.exists() or marker.read_bytes() != deps.read_bytes():
    subprocess.check_call([python, "-m", "pip", "install", "-r", deps])
    marker.write_bytes(deps.read_bytes())
os.execv(str(python), [str(python), str(root / "app.py"), "--demo", *sys.argv[1:]])
