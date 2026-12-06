# Builds the web installer's site (GitHub Pages, .github/workflows/pages.yml) from the
# files of a release:  python3 tools/pages_site.py <release files> <site> <tag> <release page>
#   site/                 installer/ (the page and esptool-js)
#   site/fw/<board>/      the flash files (from dogc-usb-<board>.zip)
#   site/fw/release.json  version, tag, and per board the files with their addresses
import glob, json, os, re, shutil, sys, zipfile

src, site, tag, page = sys.argv[1:5]
root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
shutil.rmtree(site, ignore_errors=True)
shutil.copytree(os.path.join(root, "installer"), site)
rel = {"tag": tag, "page": page, "version": open(os.path.join(src, "version.txt")).read().strip(), "boards": {}}
for zp in sorted(glob.glob(os.path.join(src, "dogc-usb-*.zip"))):
    board = re.match(r"dogc-usb-(.+)\.zip$", os.path.basename(zp)).group(1)
    d = os.path.join(site, "fw", board)
    os.makedirs(d)
    flash = []
    with zipfile.ZipFile(zp) as z:
        text = z.read("README.txt").decode()
        for line in text[text.index("Addresses:"):].splitlines():  # "  0x10000  dogc.bin": the addresses, from the zip
            m = re.match(r"\s+(0x[0-9a-fA-F]+)\s+(\S+\.bin)\s*$", line)
            if m:
                flash.append({"addr": m.group(1), "file": m.group(2)})
                open(os.path.join(d, m.group(2)), "wb").write(z.read(m.group(2)))
    if len(flash) != 4 or flash[3]["file"] != "dogc.bin":
        sys.exit("pages_site: unexpected flash list in %s: %r" % (zp, flash))
    rel["boards"][board] = {"flash": flash}
if not rel["boards"]:
    sys.exit("pages_site: no dogc-usb-<board>.zip in " + src)
json.dump(rel, open(os.path.join(site, "fw", "release.json"), "w"), indent=1)
open(os.path.join(site, ".nojekyll"), "w").close()
print("pages_site: DogC %s (%s), boards: %s" % (rel["version"], tag, ", ".join(rel["boards"])))
