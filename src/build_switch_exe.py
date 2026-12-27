# -*- coding: utf-8 -*-
import os
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
PY = sys.executable
entry = os.path.join(HERE, "switch_backend_app.py")
dist = os.path.join(HERE, "dist_switch")
work = os.path.join(HERE, "build_switch")
spec = os.path.join(HERE, "spec_switch")
os.makedirs(dist, exist_ok=True)

cmd = [
    PY, "-m", "PyInstaller",
    "--noconfirm", "--clean",
    "--onefile", "--windowed", "--noupx",
    "--exclude-module", "numpy",
    "--exclude-module", "cv2",
    "--name", "switch后台",
    "--paths", HERE,
    "--hidden-import", "wb_pool_admin",
    "--hidden-import", "wb_link_bridge",
    "--hidden-import", "wb_qr_login",
    "--hidden-import", "wb_phone_login",
    "--hidden-import", "wb_tooltip",
    "--hidden-import", "wb_slider_captcha",
    "--hidden-import", "cryptography",
    "--collect-submodules", "cryptography",
    "--hidden-import", "PIL",
    "--hidden-import", "PIL.Image",
    "--hidden-import", "PIL.ImageFilter",
    "--hidden-import", "PIL.JpegImagePlugin",
    "--hidden-import", "PIL.PngImagePlugin",
    "--distpath", dist,
    "--workpath", work,
    "--specpath", spec,
    entry,
]
print("Running:", subprocess.list2cmdline(cmd), flush=True)
p = subprocess.run(cmd, cwd=HERE)
print("PyInstaller exit code:", p.returncode, flush=True)
sys.exit(p.returncode)
