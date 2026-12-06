# Builds a DogC release into release/:  python3 tools/release.py
# For every board (the envs of platformio.ini):
#   dogc-usb-<board>.zip       everything for a cable install (bootloader, partition table,
#                              boot_app0, DogC; README.txt with the addresses), used by the
#                              web installer too
# and version.txt (the version DogC compares with its own), release/TAG ("v1.2.3").
# Then: gh release create $(cat release/TAG) release/* --title "DogC $(cat release/TAG)"
# version.txt is what DogC compares with its own (System › Update). Publishing a release redeploys the web installer (.github/workflows/pages.yml).
import configparser, csv, os, re, shutil, subprocess, sys, zipfile

root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
pio = os.path.expanduser("~/.platformio/penv/bin/pio")
if not os.path.exists(pio):
    pio = "pio"
ver = re.search(r'#define\s+DOGC_VERSION\s+"([^"]+)"', open(os.path.join(root, "include/config.h")).read()).group(1)

parts = {}
for row in csv.reader(l for l in open(os.path.join(root, "partitions_dogc.csv")) if l.strip() and not l.startswith("#")):
    row = [c.strip() for c in row]
    parts[row[0]] = (int(row[3], 16), int(row[4], 16))
boot_app0 = os.path.expanduser("~/.platformio/packages/framework-arduinoespressif32/tools/partitions/boot_app0.bin")

ini = configparser.ConfigParser(interpolation=None)
ini.read(os.path.join(root, "platformio.ini"))
boards = [s[4:] for s in ini.sections() if s.startswith("env:")]

def run(cwd, env):
    print("== build %s" % env)
    subprocess.run([pio, "run", "-e", env], cwd=cwd, check=True, stdout=subprocess.DEVNULL)

out = os.path.join(root, "release")
shutil.rmtree(out, ignore_errors=True)
os.makedirs(out)
for b in boards:
    run(root, b)
    bd = os.path.join(root, ".pio/build", b)
    app = os.path.join(bd, "firmware.bin")
    if os.path.getsize(app) > parts["app0"][1]:
        sys.exit("release: %s is too big for app0" % app)
    flash = [(0x0, "bootloader.bin", os.path.join(bd, "bootloader.bin")),
             (0x8000, "partitions.bin", os.path.join(bd, "partitions.bin")),
             (parts["otadata"][0], "boot_app0.bin", boot_app0),
             (parts["app0"][0], "dogc.bin", app)]
    chip = "esp32s3" if "s3" in b else "esp32c3"
    readme = ("DogC %s for %s\n\nFlash with esptool (or open https://zapirio.github.io/DogC/ in Chrome or Edge):\n\n"
              "  esptool --chip %s write_flash \\\n" % (ver, b, chip) +
              " \\\n".join("    0x%x %s" % (a, n) for a, n, _ in flash) +
              "\n\nAddresses:\n" + "".join("  0x%x  %s\n" % (a, n) for a, n, _ in flash) +
              "\nRun erase_flash first (or add --erase-all) to start as new.\n"
              "Settings, Wi-Fi and lists stay otherwise.\n\nLicense: Apache 2.0 (LICENSE, NOTICE, LICENSING.md); "
              "source: https://github.com/Zapirio/DogC\n")
    with zipfile.ZipFile(os.path.join(out, "dogc-usb-%s.zip" % b), "w", zipfile.ZIP_DEFLATED) as z:
        z.writestr("README.txt", readme)
        for _, n, p in flash:
            z.write(p, n)
        for n in ("LICENSE", "NOTICE", "LICENSING.md"):
            z.write(os.path.join(root, n), n)
open(os.path.join(out, "version.txt"), "w").write(ver + "\n")
open(os.path.join(out, "TAG"), "w").write("v" + ver + "\n")
print("release: DogC %s, %d boards in release/" % (ver, len(boards)))
