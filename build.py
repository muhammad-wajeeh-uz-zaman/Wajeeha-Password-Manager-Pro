"""Run on each OS:  python build.py   -> dist/WajeehaPasswordManager(.exe)
Needs wpm.ico and wpm.png next to this file. Your dist/vault.db is never touched."""
import subprocess, sys, venv, os, shutil, pathlib

here = pathlib.Path(__file__).resolve().parent
os.chdir(here)
ico, png = here / "wpm.ico", here / "wpm.png"
for f in (ico, png, here / "wajeeha_pm.py"):
    if not f.exists(): sys.exit(f"Missing file: {f}")

# remove stale build output. A leftover .spec file makes PyInstaller IGNORE --icon, so it must go.
shutil.rmtree("build", ignore_errors=True)
for f in here.glob("*.spec"): f.unlink()
exe_name = "WajeehaPasswordManager" + (".exe" if sys.platform == "win32" else "")
(here / "dist" / exe_name).unlink(missing_ok=True)

env = here / "build_env"
if not env.exists(): venv.create(env, with_pip=True)
py = str(env / ("Scripts/python.exe" if sys.platform == "win32" else "bin/python"))
subprocess.check_call([py, "-m", "pip", "install", "-r", "requirements.txt", "pyinstaller"])

cmd = [py, "-m", "PyInstaller", "--noconfirm", "--clean", "--windowed", "--onefile", "--name", "WajeehaPasswordManager",
       "--add-data", f"{png}{os.pathsep}.", "--add-data", f"{ico}{os.pathsep}."]
if sys.platform in ("win32", "darwin"): cmd += ["--icon", str(ico)]
subprocess.check_call(cmd + [str(here / "wajeeha_pm.py")])

if sys.platform == "win32":  # verify the icon really is inside the exe
    check = ("import pefile,sys;pe=pefile.PE(sys.argv[1]);"
             "ids=[e.id for e in pe.DIRECTORY_ENTRY_RESOURCE.entries];"
             "print('ICON EMBEDDED OK' if 14 in ids else 'ICON MISSING in exe')")
    subprocess.call([py, "-c", check, str(here / "dist" / exe_name)])
print("Built:", here / "dist" / exe_name)
