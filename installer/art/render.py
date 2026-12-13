"""
Renders the installer artwork (dialog.html, banner.html) to the bitmaps WiX embeds (dialog.bmp, banner.bmp).

WixUI expects a 493 x 312 side panel and a 493 x 58 banner. They are drawn here at 2x (986 x 624 and 986 x 116) so they
stay sharp on high-DPI screens; Windows scales them to the dialog. The pictures are designed so that Windows' own black
dialog text lands on their light areas.

    python installer/art/render.py            (needs Google Chrome or Microsoft Edge, and Pillow)

Chrome runs headless with a throwaway profile and no network. Only run it when the artwork changes; the bitmaps are
committed, so a release build does not need a browser.
"""
import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

from PIL import Image

HERE = Path(__file__).resolve().parent
SCALE = 2
ART = {"dialog": (493, 312), "banner": (493, 58)}


def browser() -> str:
    candidates = [
        os.path.expandvars(r"%ProgramFiles%\Google\Chrome\Application\chrome.exe"),
        os.path.expandvars(r"%ProgramFiles(x86)%\Google\Chrome\Application\chrome.exe"),
        os.path.expandvars(r"%ProgramFiles(x86)%\Microsoft\Edge\Application\msedge.exe"),
        os.path.expandvars(r"%ProgramFiles%\Microsoft\Edge\Application\msedge.exe"),
    ]
    for c in candidates:
        if os.path.isfile(c):
            return c
    sys.exit("No Chrome or Edge found to render the artwork.")


def render(exe: str, name: str, size: tuple[int, int]) -> None:
    w, h = size
    html = HERE / f"{name}.html"
    profile = tempfile.mkdtemp(prefix="bruce-art-")
    png = Path(profile) / f"{name}.png"   # the screenshot stays in the throwaway profile folder
    try:
        subprocess.run(
            [exe, "--headless=new", "--disable-gpu", "--hide-scrollbars", "--no-first-run",
             "--no-default-browser-check", "--disable-extensions", "--disable-background-networking",
             f"--user-data-dir={profile}", f"--force-device-scale-factor={SCALE}",
             f"--window-size={w},{h}", f"--screenshot={png}", html.as_uri()],
            check=True, timeout=60, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        with Image.open(png) as shot:
            img = shot.convert("RGB")
    finally:
        shutil.rmtree(profile, ignore_errors=True)
    if img.size != (w * SCALE, h * SCALE):
        img = img.resize((w * SCALE, h * SCALE), Image.LANCZOS)
    img.save(HERE / f"{name}.bmp", "BMP")   # 24-bit, which is what Windows Installer dialogs take
    print(f"{name}.bmp {img.size[0]}x{img.size[1]}")


if __name__ == "__main__":
    exe = browser()
    for name, size in ART.items():
        render(exe, name, size)
