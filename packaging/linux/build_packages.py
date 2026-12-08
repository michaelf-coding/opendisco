#!/usr/bin/env python3
"""Build OpenDisco's Linux packages, on a Mac or a Linux PC with Docker.

- A .deb for Ubuntu 24.04 LTS (and Mint 22, Pop!_OS 24.04) and an .rpm for Fedora 44, made by
  Briefcase inside a container of that release. Each bundles Toga and a PyGObject compiled for
  that release's Python, so each fits its own distro release.
- A portable .tar.gz for any distro: the command-line tool runs on any Python 3.8+, and the app
  sets up its own Python environment the first time it opens (see README-LINUX.md).
- An AppImage for Ubuntu 24.04, Debian 13, Fedora 40 and later, built in Ubuntu 24.04 by
  appimage/build-appimage.sh: its own Python, PyGObject and Toga over the system's GTK. Also
  fetches the source of the one system library it carries (girepository-2.0, LGPL) for the release.

    .venv/bin/python packaging/linux/build_packages.py                  # all three, x86-64
    .venv/bin/python packaging/linux/build_packages.py --arch arm64     # ARM PCs, Raspberry Pi 5
    .venv/bin/python packaging/linux/build_packages.py --only tar.gz
    .venv/bin/python packaging/linux/build_packages.py --only appimage

The sources are copied into the container and the package copied out, rather than shared:
Docker on a Mac shares folders unreliably under a build's file churn. On a Mac, Docker can come
from colima (brew install colima docker docker-buildx); x86-64 builds then run emulated. Use
QEMU (colima start --vz-rosetta=false): under Rosetta, Ubuntu's Python 3.12 crashes while
installing. Emulated compilers occasionally crash under heavy parallel load, so each build gets
two CPUs; if one still fails with "internal compiler error", run it again.
"""
import argparse
import datetime
import io
import re
import shutil
import subprocess
import sys
import tarfile
import tomllib
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
HERE = Path(__file__).resolve().parent
NEEDED = ("src", "pyproject.toml", "LICENSE")  # with CHANGELOG.md, all Briefcase reads
TERMS_TRANSLATED = ("TERMS.es.md", "TERMS.pt-BR.md", "TERMS.ja.md")  # beside TERMS.md in the AppImage's docs
# format -> (container image, the release's name in the file name, how to install packages)
TARGETS = {
    "deb": ("ubuntu:24.04", "ubuntu-24.04",
            "export DEBIAN_FRONTEND=noninteractive; apt-get update -qq && apt-get install -y -qq "
            "python3-dev python3-venv git build-essential pkg-config dpkg-dev {requires} >/dev/null"),
    "rpm": ("fedora:44", "fedora-44",
            "dnf install -y -q python3-devel git gcc make rpm-build pkgconf-pkg-config {requires} >/dev/null"),
}
DISTRO_KEY = {"deb": "debian", "rpm": "rhel"}  # pyproject's [tool.briefcase.app.*.linux.system.<key>]
NAME = "OpenDisco"
TARBALL_MANIFEST = ".opendisco-manifest"
_WEEKDAYS = ("Mon", "Tue", "Wed", "Thu", "Fri", "Sat", "Sun")
_MONTHS = ("", "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec")
_CHANGELOG_HEADING = re.compile(
    r"^##\s+(\d+(?:\.\d+)+(?:-[0-9A-Za-z.]+)?)(?:\s+\((\d{4}-\d{2}-\d{2})\))?\s*$"
)


def app_version() -> str:
    text = (ROOT / "src" / "opendisco" / "__init__.py").read_text()
    return re.search(r'__version__ = "([^"]+)"', text).group(1)


def _rpm_date(day: datetime.date) -> str:
    return f"{_WEEKDAYS[day.weekday()]} {_MONTHS[day.month]} {day.day:02d} {day.year}"


def rpm_changelog(markdown: str) -> str:
    """CHANGELOG.md in RPM's format (Briefcase copies it into the .spec as it is): an entry per
    version, "* <date> <who> - <version>-1", then its points as "- " lines."""
    meta = tomllib.loads((ROOT / "pyproject.toml").read_text())["tool"]["briefcase"]
    entries, points, prose = [], None, None
    last_date: datetime.date | None = None
    for line in markdown.splitlines():
        if line.startswith("## "):
            match = _CHANGELOG_HEADING.match(line)
            if not match:
                points = prose = None  # skip non-release headings such as "## Unreleased"
                continue
            version, raw_date = match.groups()
            if raw_date:
                day = datetime.date.fromisoformat(raw_date)
                last_date = day
            else:
                day = last_date or datetime.date.today()
            points, prose = [], []
            entries.append((version, day, points, prose))
        elif points is not None and line.startswith("- "):
            points.append(line[2:].strip())
        elif points is not None and re.match(r"^\s+-\s+", line):
            points.append(re.sub(r"^\s+-\s+", "", line).strip())
        elif points and line.startswith("  ") and line.strip():  # a point wrapped onto the next line
            points[-1] += " " + line.strip()
        elif prose is not None and not points and line.strip() and not line.startswith("**"):
            prose.append(line.strip())
    out = []
    for version, day, pts, pr in entries:
        bullets = pts or ([" ".join(pr)] if pr else [])
        if bullets:
            out.append(
                f"* {_rpm_date(day)} {meta['author']} <{meta['author_email']}> - {version}-1\n"
                + "".join(f"- {point}\n" for point in bullets)
            )
    return "\n".join(out)


def docker(*args, **kwargs):
    return subprocess.run(["docker", *args], check=True, **kwargs)


def build_system_package(fmt: str, arch: str, out: Path, version: str) -> Path:
    """Run Briefcase natively inside a container of the target release."""
    image, label, install = TARGETS[fmt]
    project = tomllib.loads((ROOT / "pyproject.toml").read_text())
    distro = project["tool"]["briefcase"]["app"]["opendisco"]["linux"]["system"][DISTRO_KEY[fmt]]
    requires = distro["system_requires"] + distro["system_runtime_requires"]  # Briefcase checks both
    briefcase = subprocess.run([sys.executable, "-m", "pip", "show", "briefcase"], capture_output=True,
                               text=True).stdout
    briefcase = re.search(r"^Version: (\S+)", briefcase, re.M).group(1)  # the same Briefcase as here
    name = f"opendisco-build-{fmt}-{arch}"
    subprocess.run(["docker", "rm", "-f", name], capture_output=True)
    print(f"--- {image} ({arch}): Briefcase {briefcase}", flush=True)
    emulated = ["--cpuset-cpus", "0,1"] if sys.platform == "darwin" else []  # see the notes above
    docker("run", "-d", "--name", name, "--platform", f"linux/{arch}", *emulated,
           image, "sleep", "infinity", stdout=subprocess.DEVNULL)
    try:
        docker("exec", name, "mkdir", "-p", "/src")
        for item in NEEDED:
            docker("cp", str(ROOT / item), f"{name}:/src/{item}")
        changelog = (ROOT / "CHANGELOG.md").read_text()
        docker("exec", "-i", name, "sh", "-c", "cat > /src/CHANGELOG.md",
               input=(rpm_changelog(changelog) if fmt == "rpm" else changelog).encode())
        docker("exec", name, "sh", "-c", "find /src -name __pycache__ -prune -exec rm -rf {} + ; "
                                         "find /src -name .DS_Store -delete")
        docker("exec", name, "sh", "-c", install.format(requires=" ".join(requires)))
        # Briefcase writes "License: Unknown" into every .rpm (its TODO, issue #1829): use ours.
        rpm_license = ("sed -i 's/\"License:        Unknown\"/f\"License:        {app.license}\"/' "
                       "/briefcase/lib/python3*/site-packages/briefcase/platforms/linux/system.py && "
                       if fmt == "rpm" else "")
        docker("exec", name, "sh", "-c",
               f"python3 -m venv /briefcase && /briefcase/bin/pip install -q briefcase=={briefcase} && "
               f"{rpm_license}cd /src && "
               "for step in create build package; do "
               "/briefcase/bin/briefcase $step linux system $([ $step = package ] && echo --adhoc-sign) --no-input "
               "|| exit 1; done")
        made = docker("exec", name, "sh", "-c", f"ls /src/dist/*.{fmt}", capture_output=True,
                      text=True).stdout.split()
        dest = out / (f"{NAME}-{version}-{label}-{arch}.deb" if fmt == "deb"
                      else f"{NAME}-{version}-{label}-{'x86_64' if arch == 'amd64' else 'aarch64'}.rpm")
        docker("cp", f"{name}:{made[-1]}", str(dest))
        return dest
    finally:
        subprocess.run(["docker", "rm", "-f", name], capture_output=True)


def build_appimage(arch: str, out: Path, version: str) -> list:
    """The AppImage, and the source package of the GLib library it carries (see the docstring)."""
    if arch != "amd64":
        sys.exit("error: the AppImage is built for x86-64 only so far")
    name = "opendisco-build-appimage"
    subprocess.run(["docker", "rm", "-f", name], capture_output=True)
    print("--- ubuntu:24.04: AppImage", flush=True)
    docker("run", "-d", "--name", name, "--platform", "linux/amd64", "ubuntu:24.04", "sleep", "infinity",
           stdout=subprocess.DEVNULL)
    try:
        docker("exec", name, "mkdir", "-p", "/src/packaging/linux")
        for item in (*NEEDED, "CHANGELOG.md", "NOTICE", "TERMS.md", *TERMS_TRANSLATED):
            docker("cp", str(ROOT / item), f"{name}:/src/{item}")
        docker("cp", str(HERE / "appimage"), f"{name}:/src/packaging/linux/appimage")
        docker("exec", name, "bash", "/src/packaging/linux/appimage/build-appimage.sh", version)
        made = docker("exec", name, "sh", "-c", "ls /out", capture_output=True, text=True).stdout.split()
        for file in made:
            docker("cp", f"{name}:/out/{file}", str(out / file))
        return [out / file for file in made]
    finally:
        subprocess.run(["docker", "rm", "-f", name], capture_output=True)


def build_tarball(out: Path, version: str) -> Path:
    """The portable version: the app's source with a launcher, for any distro."""
    top = f"opendisco-{version}"
    dest = out / f"{NAME}-{version}-linux.tar.gz"
    shipped = (HERE / "opendisco", HERE / "install-desktop-entry.sh", HERE / "README-LINUX.md",
               ROOT / "LICENSE", ROOT / "NOTICE")
    manifest_entries = ["src", *(path.name for path in shipped), TARBALL_MANIFEST]
    manifest_bytes = ("\n".join(manifest_entries) + "\n").encode("utf-8")

    def clean(info: tarfile.TarInfo):
        if "__pycache__" in info.name or info.name.endswith((".pyc", ".DS_Store", ".icns", ".ico")):
            return None
        info.uid = info.gid = 0
        info.uname = info.gname = "root"
        if info.isfile() and not info.name.endswith((".sh", "opendisco")):
            info.mode = 0o644
        elif info.isfile() or info.isdir():
            info.mode = 0o755
        return info

    with tarfile.open(dest, "w:gz") as tar:
        tar.add(ROOT / "src" / "opendisco", f"{top}/src/opendisco", filter=clean)
        for path in shipped:
            tar.add(path, f"{top}/{path.name}", filter=clean)
        manifest = tarfile.TarInfo(f"{top}/{TARBALL_MANIFEST}")
        manifest.size = len(manifest_bytes)
        manifest.mtime = int((ROOT / "LICENSE").stat().st_mtime)
        manifest.uid = manifest.gid = 0
        manifest.uname = manifest.gname = "root"
        manifest.mode = 0o644
        tar.addfile(manifest, io.BytesIO(manifest_bytes))
    return dest


def main() -> int:
    parser = argparse.ArgumentParser(description="Build the Linux .deb, .rpm, portable .tar.gz and AppImage.")
    parser.add_argument("--arch", choices=("amd64", "arm64"), default="amd64",
                        help="CPU to build the .deb and .rpm for (default amd64: x86-64 PCs)")
    parser.add_argument("--only", choices=("deb", "rpm", "tar.gz", "appimage"), action="append",
                        help="build just this format (repeatable)")
    parser.add_argument("--out", default=str(ROOT / "dist"), help="where the packages go (default dist/)")
    args = parser.parse_args()
    formats = args.only or ["deb", "rpm", "tar.gz", "appimage"]
    version = app_version()
    out = Path(args.out)
    out.mkdir(parents=True, exist_ok=True)
    if {"deb", "rpm", "appimage"} & set(formats) and not shutil.which("docker"):
        sys.exit("error: building the .deb, .rpm and AppImage needs Docker (on a Mac: brew install colima docker)")
    built = [build_system_package(fmt, args.arch, out, version) for fmt in formats if fmt in TARGETS]
    if "tar.gz" in formats:
        built.append(build_tarball(out, version))
    if "appimage" in formats:
        built += build_appimage(args.arch, out, version)
    for path in built:
        print(f"Built {path} ({path.stat().st_size / 1e6:.1f} MB)")
    return 0


if __name__ == "__main__":
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
    import update_key  # the update key goes in for the build only (docs/UPDATES.md)
    sys.exit(update_key.run(main))
