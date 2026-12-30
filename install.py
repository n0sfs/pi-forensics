#!/usr/bin/env python3
import os
import re
import sys
import json
import time
import math
import pwd
import hashlib
import getpass
import shutil
import tempfile
import subprocess
import urllib.request

if os.geteuid() != 0:
    print("[!] Error: This installation script must be run with root privileges (sudo python3 install.py).")
    sys.exit(1)

INSTALL_DIR = "/opt/pi-forensics"
# Referenced by both the sudoers block (step 4, below) and the optional TLS
# setup (step 5b, further down) - defined here, once, so the sudoers grant
# for cert/key replacement and the actual cert/key generation can never
# drift out of sync with each other.
SSL_DIR = "/etc/ssl/pi-forensics"

# Detect non-root sudo invoker as default candidate
default_user = os.environ.get("SUDO_USER")
if not default_user or default_user == "root":
    default_user = "pi"

print("====================================================")
print("      Pi Forensics Suite Auto-Installer      ")
print("====================================================")

# Interactive Prompt for System Username
print("\n[?] Service Account Setup")
user_input = input(f"Enter system username for the service [default: '{default_user}']: ").strip()
SERVICE_USER = user_input if user_input else default_user

# Check if user exists; offer creation if missing
try:
    user_info = pwd.getpwnam(SERVICE_USER)
except KeyError:
    print(f"\n[!] User '{SERVICE_USER}' does not exist on this system.")
    create_choice = input(f"Would you like to create user '{SERVICE_USER}' now? [Y/n]: ").strip().lower()
    
    if create_choice in ['', 'y', 'yes']:
        try:
            print(f"[*] Creating system user '{SERVICE_USER}'...")
            subprocess.run(["useradd", "-m", "-s", "/bin/bash", SERVICE_USER], check=True)
            
            # Set account password interactively. This is the LINUX login for
            # this account (SSH, physical console) - a separate thing from
            # the web dashboard login configured just below, which a
            # first-timer could easily conflate since both get set in the
            # same few minutes of setup.
            print(f"[?] Set a LOGIN password for the Linux account '{SERVICE_USER}' (used for SSH/console - "
                  f"this is separate from the web dashboard login you'll set up next):")
            subprocess.run(["passwd", SERVICE_USER], check=True)
            
            # Add user to standard kiosk/hardware access groups.
            # Deliberately NOT adding 'sudo' here - the scoped
            # /etc/sudoers.d/pi-forensics file (below) already grants
            # exactly the privileged commands the app needs. Blanket sudo
            # group membership would defeat the point of that scoping.
            #
            # Deliberately NOT adding 'disk' either (removed 2026-08-22,
            # confirmed live and empirically on a real deployed station -
            # see the dated CLAUDE.md entry). 'disk' group membership grants
            # unrestricted read+write to every block device on the system,
            # a much broader ambient capability than this app actually
            # needs - Live Device Preview and LUKS unlock both already grant
            # exactly the narrow, reversible read access they require via a
            # scoped `sudo setfacl` ACL on one specific device at a time
            # (see _grant_device_preview_acl()/_luks_unlock()), and every
            # other device read in this app already goes through a `sudo`-
            # wrapped tool (dc3dd/dcfldd/ewfacquire/ddrescue/photorec/etc.).
            # Confirmed via a full-codebase audit before removing this that
            # nothing else relies on ambient disk-group access (lsblk's
            # FSTYPE/model columns come from the udev database cache, not a
            # direct device open, and were verified to still populate
            # correctly with 'disk' removed).
            for group in ["video", "render", "input", "plugdev"]:
                subprocess.run(["usermod", "-aG", group, SERVICE_USER], capture_output=True)
                
            user_info = pwd.getpwnam(SERVICE_USER)
            print(f"[+] User '{SERVICE_USER}' created successfully!")
        except subprocess.CalledProcessError as e:
            print(f"[!] Failed to create user '{SERVICE_USER}': {e}")
            sys.exit(1)
    else:
        print("[!] Installation aborted. Rerun with a valid system user.")
        sys.exit(1)

USER_HOME = user_info.pw_dir
print(f"[+] Service target user set to: '{SERVICE_USER}' (Home: {USER_HOME})")

# 0b. Web Dashboard Login Credentials
# This is separate from SERVICE_USER above - SERVICE_USER is the Linux
# account the process runs as; this is the HTTP Basic Auth login for the
# dashboard itself. Both default to something ('admin'/'forensics') if you
# just hit Enter, but leaving the password at its default is exactly the
# kind of thing that gets a forensic station compromised on a shared
# network - don't skip this if you can avoid it.
print("\n[?] Web Dashboard Login")
web_user_input = input("Enter dashboard username [default: 'admin']: ").strip()
FORENSIC_USER = web_user_input if web_user_input else "admin"

def _existing_account_hash(username, config_path=os.path.join(INSTALL_DIR, "runtime_config.json")):
    """The stored password hash of `username` if a previous install already
    created that account, else None. A re-run never changes an existing
    account's password (see the seeding step below), so it must not ask for
    one either (2026-11-21: it did, and then warned the password was still
    the default when the examiner left the unused prompt blank)."""
    try:
        with open(config_path) as f:
            cfg = json.load(f)
        for u in cfg.get("users", []) if isinstance(cfg, dict) else []:
            if isinstance(u, dict) and u.get("username") == username:
                return u.get("password_hash") or ""
    except (OSError, ValueError):
        pass
    return None


EXISTING_ADMIN_HASH = _existing_account_hash(FORENSIC_USER)
FORENSIC_PASS = "forensics"
if EXISTING_ADMIN_HASH is not None:
    print(f"[*] Dashboard account '{FORENSIC_USER}' already exists - keeping its current password "
          f"(change it from Settings > User Accounts).")
while EXISTING_ADMIN_HASH is None:
    pw1 = getpass.getpass("Enter dashboard password (min 8 chars, hidden) "
                           "[leave blank to keep the default 'forensics' - NOT recommended]: ")
    if not pw1:
        # A second, typed (not just Enter-to-skip) confirmation - this
        # station is reachable over the LAN by default (GUNICORN_BIND is
        # 0.0.0.0:5000), so shipping with a published default password is a
        # real compromise vector, not just a style nitpick. Matches the
        # friction level this project already uses for other risky
        # confirmations (Settings' config restore requires typing "RESTORE").
        confirm_default = input("[!] Type YES to confirm you want to keep the default password 'forensics': ").strip()
        if confirm_default != "YES":
            print("[*] Not confirmed - please enter a password.")
            continue
        print("[!] Keeping default password 'forensics'. Change it immediately after "
              "install in Settings > User Accounts.")
        break
    if len(pw1) < 8:
        print("[!] Password must be at least 8 characters. Try again.")
        continue
    pw2 = getpass.getpass("Confirm dashboard password: ")
    if pw1 != pw2:
        print("[!] Passwords did not match. Try again.")
        continue
    FORENSIC_PASS = pw1
    print(f"[+] Dashboard login set to '{FORENSIC_USER}' with the password you entered.")
    break

# 1. Install Required APT Packages (Including gddrescue & ReportLab dependencies)
print("\n[*] Installing system dependencies via APT...")
# Adding, removing, or changing a package below (or a vendored/git-cloned
# tool further down this file) - update THIRD_PARTY_NOTICES.md (repo root)
# too. It tracks each dependency's own license separately from this
# project's own MIT license - this list and requirements.txt are its
# two sources of truth.
apt_packages = [
    "python3-venv", "python3-pip", "python3-psutil", "python3-dev",
    "dc3dd", "dcfldd", "ewf-tools", "gddrescue", "afflib-tools", "smartmontools",
    "util-linux", "udevil", "cifs-utils", "nfs-common",
    "smbclient", "sshfs",  # SFTP network-share mounting (FUSE-based, provides /usr/bin/sshfs - verified present on Debian trixie/arm64)
    "chromium-browser", "curl", "git",
    "libopenjp2-7", "libtiff6",
    "libimobiledevice-utils", "usbmuxd",  # iOS device backup (idevice_id, ideviceinfo, idevicebackup2)
    "adb", "android-sdk-platform-tools-common",  # Android device backup/pull (udev rules let plugdev group access USB without root)
    "nginx", "openssl",  # optional TLS reverse proxy (examiner is prompted below)
    "wvkbd",  # on-screen keyboard for kiosk touchscreen input (wlroots/labwc-native, see kiosk autostart)
    "testdisk",  # provides photorec (file carving/recovery) - pairs with ddrescue for damaged drives
    "libimage-exiftool-perl",  # exiftool - file metadata viewer
    "sleuthkit", "libewf-dev",  # fls/mmls/icat - browse filesystems inside acquired images; libewf-dev maximizes chance of E01 support (verified at runtime, not guaranteed - see app.py)
    "binwalk",  # embedded filesystem/firmware signature scanning
    "clamav", "clamav-freshclam",  # malware scanning (clamscan) - freshclam keeps virus definitions updated
    "hashdeep",  # recursive directory hashing/manifests
    # NOTE: no bulk-extractor package here. It isn't in Debian's mainline
    # archive (only found in Kali/Parrot's own non-free repos), and since
    # apt-get install with an unrecognized package name fails the whole
    # command, including it here would have crashed this entire install
    # before sudoers/systemd/anything after it in this list ran. The
    # "Quick Triage Scan" feature was rebuilt as a native Python scanner
    # instead (see TRIAGE_PATTERNS in app.py) rather than depending on this
    # tool at all, so there's no external package needed for it anymore.
    "extundelete",  # deleted-file recovery for ext2/3/4 filesystems specifically
    "foremost", "scalpel",  # alternate signature-based file carvers to PhotoRec
    "dislocker",  # unlocks BitLocker-encrypted volumes (given a recovery key) for acquisition
                  # or File Explorer browsing - confirmed present on Debian trixie/arm64
                  # (0.7.3+git20240607-3+b1) via apt-cache before adding here, per this
                  # project's own hard-won "verify package existence first" rule.
    "acl",  # provides /usr/bin/setfacl - Live Device Preview's narrow, reversible read-ACL
            # grant on a single block device (the device stays hardware read-only via the
            # existing udev blockdev --setro rule regardless; this only ever adds read).
            # Standard Debian default-set package (Priority: standard) - present on virtually
            # every install, but added explicitly rather than assumed, per this project's own
            # "verify package existence first" rule.
    "cryptsetup-bin",  # unlocks LUKS-encrypted volumes for acquisition or File Explorer
                       # browsing, mirroring dislocker's BitLocker support - deliberately the
                       # minimal-deps variant (not the plain "cryptsetup" metapackage, which
                       # pulls in cryptsetup-initramfs for boot-time root-disk decryption, not
                       # needed here). Confirmed present on Debian trixie/arm64
                       # (2:2.7.5-2, deps: libblkid1/libc6/libcryptsetup12/libpopt0/libuuid1
                       # only) via apt-cache before adding here. losetup/dmsetup (also used by
                       # the LUKS unlock flow) are already provided by util-linux above.
    "cargo", "rustc",  # Trail of Bits publishes no binary releases of mquire (Linux memory
                       # forensics) at all (confirmed against the GitHub API), so SOME real Rust
                       # toolchain is genuinely required, not a convenience. **This pinned Debian
                       # package (1.85.0+dfsg3-1 on trixie/arm64) was originally chosen instead of
                       # rustup specifically for reproducibility - that choice has since been
                       # reversed for the actual mquire build itself** (see the real, live-
                       # confirmed reasoning in the mquire build step below - Debian's own rustc is
                       # confirmed too old for mquire's current dependency tree, and rustup is now
                       # used there instead). Left here anyway, harmlessly - a real, if unused by
                       # mquire specifically, fallback Rust toolchain costs little to keep
                       # installed, on the chance a future dependency change stops needing rustup.
    "pcscd", "pcsc-tools",  # PC/SC smart-card daemon + utilities, for SIM/UICC card
                            # forensics (pysim, see the build step below) - confirmed present on
                            # Debian trixie/arm64 (2.3.3-1 / 1.7.3-1) via apt-cache before adding.
                            # pcscd.socket is enabled by default on install and starts the daemon
                            # on-demand (socket activation) - no explicit systemctl enable needed here.
    "libpcsclite-dev",  # headers (winscard.h) needed to compile pyscard, pysim's own PC/SC
                        # binding - confirmed live that no prebuilt wheel exists for pyscard on
                        # PyPI or piwheels for any platform (source-only distribution), and that
                        # the build genuinely fails without this exact package (a real, reproduced
                        # compile error: "fatal error: winscard.h: No such file or directory").
    "exfatprogs",  # mkfs.exfat/fsck.exfat/exfatlabel - the Live Collection USB feature's
                   # target filesystem (native read-write on modern Windows/macOS/Linux,
                   # unlike FAT32's 4GB file cap or NTFS's no-native-macOS-write limitation -
                   # see core/live_collection_utils.py's own docstring for the full reasoning).
    "bindfs",  # F2FS filesystem browsing (routes/file_explorer.py) - Sleuth Kit/pytsk3 has no
               # F2FS driver at all, so an already-acquired image's F2FS content is instead
               # mounted read-only through the kernel's own native F2FS driver (confirmed
               # compiled directly into this station's kernel, not a loadable module) and then
               # presented via a read-only bindfs mount with every file remapped to appear
               # owned by this app's own unprivileged service account - a genuine Linux-native
               # filesystem, unlike the FAT/exFAT volumes BitLocker/VeraCrypt decrypt into, has
               # real per-inode Unix ownership baked in with no uid=/gid=-style mount-option
               # override, and a rooted Android device's own F2FS data partition is full of
               # files this app's own service account otherwise couldn't read at all. bindfs
               # never writes back to the F2FS mount underneath it, so this never risks altering
               # the acquired image's own bytes. Confirmed present on Debian trixie/arm64
               # (1.14.7-1.1+b2, deps: fuse/libfuse2t64/libc6 only) via apt-cache before adding.
    "f2fs-tools",  # NOT required for the F2FS browsing feature itself (mount(8) talks to the
                   # kernel's own compiled-in F2FS driver directly with no userspace helper
                   # needed for a plain read-only mount) - installed purely so mkfs.f2fs/
                   # fsck.f2fs/dump.f2fs are available for building/inspecting a real F2FS test
                   # image on this station. Confirmed present on Debian trixie/arm64 (1.16.0-
                   # 1.1+b1) via apt-cache before adding.
    "jmtpfs",  # MTP fallback acquisition (routes/mobile.py) - a FUSE filesystem for mounting a
               # connected Android device's shared storage over MTP (the "File Transfer" USB
               # mode every stock device offers with zero developer-mode setup), used only when
               # adb/USB debugging isn't available or authorized. Confirmed present on Debian
               # trixie/arm64 (0.5-4+b2, deps: libfuse2t64/libmtp9t64/libc6 only) via apt-cache
               # before adding.
                   # Confirmed present on Debian trixie/arm64 (1.2.9-1+deb13u1) via apt-cache
                   # before adding here, per this project's own "verify package existence
                   # first" rule. Deliberately exfatprogs, not the older exfat-fuse/exfat-utils
                   # pairing - exfatprogs is the actively-maintained, kernel-driver-compatible
                   # successor Debian trixie actually ships.
    "tesseract-ocr",  # OCR text extraction from images (screenshots, scanned documents,
                      # photographed text) - a File Explorer analysis action, invoked directly
                      # via subprocess (no pytesseract pip wrapper needed - it's just a thin
                      # subprocess shim around this same CLI). Confirmed present on Debian
                      # trixie/arm64 (5.5.0-1+b1) via apt-cache before adding here. English-
                      # language data (tesseract-ocr-eng) ships bundled with this package on
                      # Debian - additional language packs are a disclosed, deliberate
                      # out-of-scope for v1, not silently missing.
    "fonts-dejavu-core",  # Greek, Cyrillic, Arabic and Hebrew text in PDF reports.
    "fonts-droid-fallback",  # Chinese, Japanese and Korean text in PDF reports. A character
                             # neither font has is printed as its [U+XXXX] code.
    "ffmpeg",  # video keyframe/thumbnail contact-sheet extraction - a File Explorer analysis
               # action. Already present as a transitive dependency on the deployed station
               # (via the Raspberry Pi OS desktop image), but declared explicitly here rather
               # than relied on undeclared, per this project's own "always declare what's
               # actually needed" discipline. Confirmed present on Debian trixie/arm64 via
               # apt-cache before adding here.
]
subprocess.run(["apt-get", "update"], check=True)
try:
    subprocess.run(["apt-get", "install", "-y"] + apt_packages, check=True)
except subprocess.CalledProcessError:
    # Every package above was verified against Debian trixie/arm64 before
    # being added (see this project's own "verify package existence first"
    # rule) - but a different Debian release, a different architecture, or a
    # derivative distro can still hit a package apt-get can't resolve, and
    # `check=True` here means ANY single one crashes the entire installer
    # before sudoers/systemd/anything after it in this file runs (this is
    # exactly the bulk-extractor incident this project's own history warns
    # about, from the other direction - a package that genuinely doesn't
    # exist on this system, not one that was wrongly assumed to). Print
    # something actionable instead of a bare traceback before re-raising -
    # this MUST still fail loudly and stop the install; a partially-applied
    # skip-and-continue here would leave a station silently missing tools.
    print("\n[!] `apt-get install` failed - at least one package above isn't available on this "
          "system. Common causes: this isn't Debian/Raspberry Pi OS trixie, or the architecture "
          "isn't arm64/amd64 as expected. Scroll up for apt's own error to see which package(s) "
          "failed, then either install a compatible OS release or remove/replace that package in "
          "install.py's apt_packages list (and update THIRD_PARTY_NOTICES.md to match) before "
          "re-running.")
    raise

# scalpel needs this curated config (its own stock config has every file
# signature disabled) - it should already be at INSTALL_DIR since the
# whole repo deploys there, but check explicitly rather than let scalpel
# silently recover nothing later if something about the deployment was
# incomplete.
scalpel_conf_check = os.path.join(INSTALL_DIR, "scalpel.conf")
if not os.path.exists(scalpel_conf_check):
    print(f"[!] scalpel.conf not found at {scalpel_conf_check} - the scalpel recovery "
          f"tool will not work correctly until this file is present (it ships with the repo, "
          f"so this usually means the deployment is missing a file - check your clone/copy).")

# Populate ClamAV's virus definition database. The clamav-freshclam package's
# own systemd timer will keep it updated afterward; this just avoids
# clamscan failing/warning against an empty database on first use. Non-fatal
# if this Pi happens to be offline right now - freshclam's own timer will
# catch up once it has connectivity.
print("\n[*] Downloading initial ClamAV virus definitions (this can take a minute)...")
subprocess.run(["systemctl", "stop", "clamav-freshclam"], capture_output=True)
fc_res = subprocess.run(["freshclam"], capture_output=True, text=True, timeout=300)
if fc_res.returncode != 0:
    print("[!] Could not download virus definitions right now - clamscan will warn until this "
          "succeeds later (clamav-freshclam's timer will retry automatically).")
subprocess.run(["systemctl", "enable", "--now", "clamav-freshclam"], capture_output=True)

# Disable background udisks2 auto-mounter to prevent desktop race conditions
subprocess.run(["systemctl", "stop", "udisks2.service"], capture_output=True)
subprocess.run(["systemctl", "disable", "udisks2.service"], capture_output=True)

# 2. Configure Virtual Environment & Python Dependencies
print("\n[*] Setting up Python virtual environment...")
venv_dir = os.path.join(INSTALL_DIR, "venv")
if not os.path.exists(venv_dir):
    subprocess.run(["python3", "-m", "venv", venv_dir], check=True)

pip_bin = os.path.join(venv_dir, "bin", "pip")
subprocess.run([pip_bin, "install", "--upgrade", "pip"], check=True)

req_file = os.path.join(INSTALL_DIR, "requirements.txt")
if os.path.exists(req_file):
    subprocess.run([pip_bin, "install", "-r", req_file], check=True)
else:
    subprocess.run([pip_bin, "install", "flask", "gunicorn", "psutil", "reportlab", "mvt", "pytsk3", "libewf-python"], check=True)

# 2b. Seed the initial admin account into runtime_config.json (the same
# store app.py's multi-user login manages at runtime - see check_auth() in
# app.py). The password hash MUST be generated via the venv's own werkzeug
# (a transitive Flask dependency, not necessarily present in system
# Python, which is what this installer itself runs under) - hashing with
# the wrong Python risks an ImportError, or worse, a hash format the
# running app's werkzeug can't verify. This is why this step waits until
# now rather than happening right after the dashboard-login prompt above.
print("\n[*] Seeding initial admin account...")
admin_seeded = False
venv_python = os.path.join(venv_dir, "bin", "python3")
if EXISTING_ADMIN_HASH is not None:
    # Nothing to hash: the account stays as it is, and no password may fall
    # back into the systemd unit below.
    admin_seeded = True
    print(f"[*] Admin account '{FORENSIC_USER}' already exists - its password was NOT changed.")
hash_res = None if EXISTING_ADMIN_HASH is not None else subprocess.run(
    [venv_python, "-c",
     "from werkzeug.security import generate_password_hash; import sys; print(generate_password_hash(sys.argv[1]))",
     FORENSIC_PASS],
    capture_output=True, text=True
)
if hash_res is None:
    pass
elif hash_res.returncode != 0:
    print(f"[!] Failed to hash the initial admin password: {hash_res.stderr.strip()}")
    print("    Falling back to the legacy FORENSIC_USER/FORENSIC_PASS env-var login for now - "
          "create a real account from the Settings tab once the station is up.")
else:
    runtime_config_path = os.path.join(INSTALL_DIR, "runtime_config.json")
    runtime_cfg = {}
    if os.path.exists(runtime_config_path):
        try:
            with open(runtime_config_path, "r") as f:
                runtime_cfg = json.load(f)
            if not isinstance(runtime_cfg, dict):
                raise ValueError("not a settings object")
        except Exception as e:
            # Keep the unreadable file for repair rather than silently writing
            # a fresh one over every account and list it held (2026-10-02).
            kept = f"{runtime_config_path}.unreadable-{time.strftime('%Y%m%d-%H%M%S')}"
            os.replace(runtime_config_path, kept)
            print(f"[!] The existing runtime_config.json could not be read ({e}). It was kept as {kept}; "
                  f"a new one is being created. Restore a configuration backup afterwards if you have one.")
            runtime_cfg = {}
    runtime_cfg.setdefault("users", [])
    if any(u.get("username") == FORENSIC_USER for u in runtime_cfg["users"]):
        # Re-running the installer: the account already exists and is NOT
        # changed here. Counts as seeded, so the password just typed is never
        # written into the systemd unit as a fallback (2026-10-02 review - that
        # copy was readable through `systemctl show`, and wasn't even the
        # account's real password).
        admin_seeded = True
        print(f"[*] Admin account '{FORENSIC_USER}' already exists - its password was NOT changed. "
              f"Change it from Settings > User Accounts if needed.")
    else:
        runtime_cfg["users"].append({
            "username": FORENSIC_USER,
            "password_hash": hash_res.stdout.strip(),
            "group_id": "admin",
            # Kept in sync for any external tooling that might still read
            # the pre-groups field directly - app.py's get_user_group_id()
            # always prefers group_id when present, this is just a legacy
            # mirror, not something app.py itself reads anymore.
            "role": "admin",
            "created_at": time.strftime("%Y-%m-%d %H:%M:%S"),
        })
        # Atomic, created 0600: the running service may be reading this file
        # right now (2026-10-02 review - it was a truncating rewrite).
        tmp_path = runtime_config_path + ".installer-tmp"
        fd = os.open(tmp_path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w") as f:
            json.dump(runtime_cfg, f, indent=2)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp_path, runtime_config_path)
        admin_seeded = True
        print(f"[+] Initial admin account '{FORENSIC_USER}' created.")

# MVT (mobile spyware/IOC scanner in the File Explorer's Actions menu) needs
# indicator files to actually match against, same idea as ClamAV's freshclam
# below - try to fetch them now so it's useful immediately, but don't fail
# the install if this Pi happens to be offline right now (the dashboard's
# Tool Versions > "Update MVT Indicators" button covers it later).
print("\n[*] Downloading initial MVT spyware/IOC indicator files...")
mvt_ios_bin = os.path.join(venv_dir, "bin", "mvt-ios")
mvt_android_bin = os.path.join(venv_dir, "bin", "mvt-android")
for mvt_bin in (mvt_ios_bin, mvt_android_bin):
    if os.path.exists(mvt_bin):
        res = subprocess.run([mvt_bin, "download-iocs"], capture_output=True, text=True, timeout=180)
        if res.returncode != 0:
            print(f"[!] Could not download IOC indicators for {os.path.basename(mvt_bin)} right now - "
                  f"use the dashboard's Tool Versions > 'Update MVT Indicators' button once online.")

# 2c. Build mquire (github.com/trailofbits/mquire, Apache License 2.0) for
# Linux memory forensics (x86_64-only for v1 - see its own worker docstring
# for why) from source. Pinned to a known-tested tag, not
# `main`/HEAD, matching this project's own "pinned known-working version"
# discipline elsewhere (e.g. pytsk3's own version floor in requirements.txt) -
# a moving upstream target here would mean install.py's own success/failure
# on a given day depends on whatever trailofbits/mquire's default branch
# happens to look like at that moment, not something worth risking for a
# build step that already needs real network access and several minutes of
# CPU time. Idempotent - skipped entirely if the binary already exists, the
# same "if not os.path.exists(...)" pattern the venv setup above already
# uses, so re-running install.py doesn't rebuild this every time.
#
# **Uses a rustup-managed toolchain, not the apt-packaged cargo/rustc above,
# for this specific build - a real, live-confirmed correction to this
# section's own original design.** This step originally used the Debian-
# packaged toolchain deliberately, for reproducibility (see the "cargo",
# "rustc" apt_packages entry above, whose own comment still explains that
# original reasoning). In practice that failed on a real, live station:
# mquire's own dependency tree (rusqlite -> libsqlite3-sys) now uses the
# `cfg_select!` macro, which Debian trixie's rustc (1.85.0) doesn't have -
# confirmed via a real failed build, not assumed, and confirmed NOT a
# disk-space issue either (real free space held steady throughout both the
# failed and the eventually-successful attempt). Since Debian's own Rust
# package version is frozen for the life of the stable release while
# mquire's upstream dependencies will only keep moving forward, relying on
# the distro package here is no longer viable - rustup is the correct,
# resilient choice specifically for this one build step. cargo/rustc stay
# in apt_packages above regardless, harmlessly - kept rather than removed,
# on the chance some future dependency change stops needing rustup at all.
# A real C toolchain (needed by libsqlite3-sys's own build.rs, which links
# against SQLite) was confirmed present and sufficient on the real trixie/
# arm64 station this was built and verified against, live end-to-end - not
# independently traced to which specific apt_package first pulls it in.
#
# Installed and run entirely AS the unprivileged service account (via
# `runuser -u SERVICE_USER`), never as root - a cargo build executes
# arbitrary third-party build-script code (e.g. libsqlite3-sys's own
# build.rs, which probes for a C compiler/vcpkg/pkg-config on the system),
# and running that as root would be a real, avoidable privilege-escalation
# surface on a device that images evidence - the same least-privilege
# reasoning behind this project's exact-match-sudoers/unprivileged-service-
# account design everywhere else. rustup's own official installer is
# naturally idempotent (confirmed live - re-running it against an already-
# installed toolchain just reports "unchanged", no re-download), so this is
# always safe to run, including on a station that already has it from an
# earlier install.py run or a manual fix. The temp build directory is
# explicitly handed to SERVICE_USER before the runuser'd git/cargo commands
# try to write into it - tempfile.mkdtemp() itself always creates it
# owner-only (0700) as whichever user install.py is running as (root), so
# without this the service account couldn't write into its own build dir.
MQUIRE_VERSION = "1.4.1"
mquire_bin_dir = os.path.join(INSTALL_DIR, "bin")
mquire_bin_path = os.path.join(mquire_bin_dir, "mquire")
if not os.path.exists(mquire_bin_path):
    print(f"\n[*] Installing a rustup-managed Rust toolchain for '{SERVICE_USER}' "
          f"(the Debian-packaged rustc is confirmed too old for mquire's current "
          f"dependencies - see the comment above this step)...")
    rustup_ok = False
    try:
        rustup_res = subprocess.run(
            ["runuser", "-u", SERVICE_USER, "--", "sh", "-c",
             "curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | "
             "sh -s -- -y --default-toolchain stable --profile minimal"],
            capture_output=True, text=True, timeout=600,
        )
        if rustup_res.returncode != 0:
            print(f"[!] Could not install rustup (no internet access right now?) - Linux memory "
                  f"forensics will not be available until this is retried. "
                  f"Error: {rustup_res.stderr.strip()[-300:]}")
        else:
            rustup_ok = True
    except subprocess.TimeoutExpired:
        print("[!] rustup install timed out - Linux memory forensics will not be available. "
              "Retry manually later.")

    if rustup_ok:
        print(f"\n[*] Building mquire {MQUIRE_VERSION} from source (Linux memory forensics)...")
        mquire_build_dir = tempfile.mkdtemp(prefix="mquire_build_")
        service_pw = pwd.getpwnam(SERVICE_USER)
        os.chown(mquire_build_dir, service_pw.pw_uid, service_pw.pw_gid)
        try:
            clone_res = subprocess.run(
                ["runuser", "-u", SERVICE_USER, "--",
                 "git", "clone", "--depth", "1", "--branch", MQUIRE_VERSION,
                 "https://github.com/trailofbits/mquire", mquire_build_dir],
                capture_output=True, text=True, timeout=120,
            )
            if clone_res.returncode != 0:
                print(f"[!] Could not clone mquire (no internet access right now?) - Linux memory "
                      f"forensics will not be available until this is retried. "
                      f"Error: {clone_res.stderr.strip()[:300]}")
            else:
                # -j 2 (not cargo's own default of one job per core) deliberately caps
                # peak memory on this board's own class of hardware - confirmed live on
                # a real low-RAM Pi that an uncapped build risks starving the machine
                # (though the already-running pi-forensics service itself stayed
                # responsive throughout in that test) while an install-time build has
                # no live service running yet anyway, so this is a conservative choice
                # rather than one proven strictly necessary at install time specifically.
                cargo_bin = os.path.join(USER_HOME, ".cargo", "bin", "cargo")
                build_res = subprocess.run(
                    ["runuser", "-u", SERVICE_USER, "--", cargo_bin, "build", "--release", "-j", "2"],
                    cwd=mquire_build_dir, capture_output=True, text=True, timeout=1800,
                )
                if build_res.returncode != 0:
                    print(f"[!] mquire build failed - Linux memory forensics will not be available. "
                          f"Error: {build_res.stderr.strip()[-500:]}")
                else:
                    built_binary = os.path.join(mquire_build_dir, "target", "release", "mquire")
                    if os.path.exists(built_binary):
                        os.makedirs(mquire_bin_dir, exist_ok=True)
                        shutil.copy2(built_binary, mquire_bin_path)
                        os.chmod(mquire_bin_path, 0o755)
                        print(f"[+] mquire {MQUIRE_VERSION} built and installed to {mquire_bin_path}.")
                    else:
                        print("[!] mquire build reported success but the binary wasn't found where expected - "
                              "Linux memory forensics will not be available.")
        except subprocess.TimeoutExpired:
            print("[!] mquire build timed out - Linux memory forensics will not be available. "
                  f"Retry manually later: as '{SERVICE_USER}', git clone the repo, run "
                  "`~/.cargo/bin/cargo build --release`, and copy target/release/mquire to "
                  f"{mquire_bin_path}.")
        finally:
            shutil.rmtree(mquire_build_dir, ignore_errors=True)

# 2d. Build ALEAPP/iLEAPP (Android/iOS Logs Events And Protobuf/Plist Parser -
# comprehensive third-party mobile artifact parsing, run against an already-
# acquired adb pull / idevicebackup2 extraction). Each gets its own isolated
# venv, not the shared one above - a real, hard pip dependency conflict was
# confirmed live before deciding this: ALEAPP pins packaging==20.1 exactly,
# iLEAPP pins packaging==24.1 exactly, and pip's own resolver refuses outright
# to install both into one shared environment. Both tools are pure CLI
# subprocesses (never imported into this app's own process - see
# core/leapp_utils.py), so per-tool isolation costs nothing extra. Pinned to
# specific commit SHAs, not `main`/HEAD (same "pinned known-working version"
# discipline as mquire above) - neither repo publishes version tags, so a
# commit SHA is the equivalent here; `git fetch --depth 1 origin <sha>` +
# `checkout FETCH_HEAD` is confirmed live to work against a real GitHub repo
# for pinning to an exact commit without a full clone. Idempotent, same
# pattern as mquire above.
LEAPP_TOOLS = [
    {
        "name": "ALEAPP", "repo": "https://github.com/abrignoni/ALEAPP",
        "commit": "1a8ffbcbc88986d2dcd054660d97fb4182dde72c",
        "requires": "Android mobile artifact parsing",
    },
    {
        "name": "ILEAPP", "repo": "https://github.com/abrignoni/iLEAPP",
        "commit": "899709e099602c26712c82416e782a49e151889e",
        "requires": "iOS mobile artifact parsing",
    },
]
leapp_dir = os.path.join(INSTALL_DIR, "leapp")
for tool in LEAPP_TOOLS:
    tool_dir = os.path.join(leapp_dir, tool["name"])
    tool_venv_dir = os.path.join(leapp_dir, f"{tool['name'].lower()}_venv")
    tool_venv_python = os.path.join(tool_venv_dir, "bin", "python3")
    if os.path.exists(tool_venv_python):
        continue
    print(f"\n[*] Installing {tool['name']} ({tool['requires']})...")
    try:
        os.makedirs(leapp_dir, exist_ok=True)
        shutil.rmtree(tool_dir, ignore_errors=True)
        os.makedirs(tool_dir, exist_ok=True)
        subprocess.run(["git", "init", "-q"], cwd=tool_dir, check=True, timeout=30)
        subprocess.run(["git", "remote", "add", "origin", tool["repo"]],
                        cwd=tool_dir, check=True, timeout=30)
        clone_res = subprocess.run(
            ["git", "fetch", "--depth", "1", "origin", tool["commit"]],
            cwd=tool_dir, capture_output=True, text=True, timeout=120,
        )
        if clone_res.returncode != 0:
            print(f"[!] Could not fetch {tool['name']} (no internet access right now?) - "
                  f"{tool['requires']} will not be available until this is retried. "
                  f"Error: {clone_res.stderr.strip()[:300]}")
            shutil.rmtree(tool_dir, ignore_errors=True)
            continue
        subprocess.run(["git", "checkout", "-q", "FETCH_HEAD"], cwd=tool_dir, check=True, timeout=30)

        subprocess.run(["python3", "-m", "venv", tool_venv_dir], check=True, timeout=120)
        tool_pip = os.path.join(tool_venv_dir, "bin", "pip")
        subprocess.run([tool_pip, "install", "--upgrade", "pip"], check=True, timeout=120)
        req_res = subprocess.run(
            [tool_pip, "install", "-r", os.path.join(tool_dir, "requirements.txt")],
            capture_output=True, text=True, timeout=1800,
        )
        if req_res.returncode != 0:
            print(f"[!] {tool['name']} dependency install failed - {tool['requires']} will not "
                  f"be available. Error: {req_res.stderr.strip()[-500:]}")
            shutil.rmtree(tool_venv_dir, ignore_errors=True)
        else:
            print(f"[+] {tool['name']} installed to {tool_dir}.")
    except subprocess.TimeoutExpired:
        print(f"[!] {tool['name']} install timed out - {tool['requires']} will not be available. "
              f"Retry manually later: git clone {tool['repo']} into {tool_dir}, checkout "
              f"{tool['commit']}, create a venv at {tool_venv_dir}, and pip install its "
              f"requirements.txt.")
    except subprocess.CalledProcessError as e:
        print(f"[!] {tool['name']} install failed ({e}) - {tool['requires']} will not be available.")

# pysim (SIM/UICC card forensics) - its own isolated venv, mirroring the
# ALEAPP/iLEAPP pattern above (see that block's own comment for why an
# isolated venv, not a confirmed dependency conflict but a large,
# uncontrolled transitive dependency tree - confirmed live: ~35 packages
# including two git-sourced ones, plus a native pyscard C-extension that
# needs libpcsclite-dev's headers, both installed above). Pinned to a
# specific commit SHA (osmocom/pysim publishes no version tags), same
# "pinned known-working version" discipline as mquire/ALEAPP/iLEAPP.
PYSIM_REPO = "https://github.com/osmocom/pysim"
PYSIM_COMMIT = "d13be84ccd0405883fa83e5365399fcc1d8a6866"
pysim_dir = os.path.join(INSTALL_DIR, "pysim")
pysim_venv_dir = os.path.join(pysim_dir, "pysim_venv")
pysim_venv_python = os.path.join(pysim_venv_dir, "bin", "python3")
if not os.path.exists(pysim_venv_python):
    print("\n[*] Installing pysim (SIM/UICC card forensics)...")
    pysim_src_dir = os.path.join(pysim_dir, "pysim_src")
    try:
        shutil.rmtree(pysim_src_dir, ignore_errors=True)
        os.makedirs(pysim_src_dir, exist_ok=True)
        subprocess.run(["git", "init", "-q"], cwd=pysim_src_dir, check=True, timeout=30)
        subprocess.run(["git", "remote", "add", "origin", PYSIM_REPO],
                        cwd=pysim_src_dir, check=True, timeout=30)
        clone_res = subprocess.run(
            ["git", "fetch", "--depth", "1", "origin", PYSIM_COMMIT],
            cwd=pysim_src_dir, capture_output=True, text=True, timeout=120,
        )
        if clone_res.returncode != 0:
            print(f"[!] Could not fetch pysim (no internet access right now?) - SIM/UICC card "
                  f"forensics will not be available until this is retried. "
                  f"Error: {clone_res.stderr.strip()[:300]}")
            shutil.rmtree(pysim_src_dir, ignore_errors=True)
        else:
            subprocess.run(["git", "checkout", "-q", "FETCH_HEAD"], cwd=pysim_src_dir, check=True, timeout=30)
            subprocess.run(["python3", "-m", "venv", pysim_venv_dir], check=True, timeout=120)
            pysim_pip = os.path.join(pysim_venv_dir, "bin", "pip")
            subprocess.run([pysim_pip, "install", "--upgrade", "pip"], check=True, timeout=120)
            # `pip install -e .` (editable), not a requirements.txt - pysim's
            # own pyproject.toml is the real dependency source; confirmed
            # live this resolves and installs the full ~35-package tree
            # (including compiling pyscard's native extension against the
            # libpcsclite-dev headers installed above) with no manual
            # requirements file needed.
            req_res = subprocess.run(
                [pysim_pip, "install", "-e", pysim_src_dir],
                capture_output=True, text=True, timeout=1800,
            )
            if req_res.returncode != 0:
                print(f"[!] pysim dependency install failed - SIM/UICC card forensics will not "
                      f"be available. Error: {req_res.stderr.strip()[-500:]}")
                shutil.rmtree(pysim_venv_dir, ignore_errors=True)
            else:
                print(f"[+] pysim installed to {pysim_src_dir}.")
    except subprocess.TimeoutExpired:
        print(f"[!] pysim install timed out - SIM/UICC card forensics will not be available. "
              f"Retry manually later: git clone {PYSIM_REPO} into {pysim_src_dir}, checkout "
              f"{PYSIM_COMMIT}, create a venv at {pysim_venv_dir}, and pip install -e it.")
    except subprocess.CalledProcessError as e:
        print(f"[!] pysim install failed ({e}) - SIM/UICC card forensics will not be available.")

# pcscd's own default polkit policy (org.debian.pcsc-lite.access_pcsc /
# access_card) only authorizes an "active" (real logged-in desktop)
# session - allow_inactive: no, allow_any: no - so this app's own
# systemd-run service account is rejected by design, confirmed live via
# pcscd's own journal log ("NOT authorized for action: access_pcsc")
# before writing this. A minimal, exact-match polkit rule grants exactly
# those two actions to exactly this station's service account - not a
# broad policy loosening, matching this project's own sudoers-grant
# philosophy elsewhere (pin the exact grant, never widen more than needed).
print("\n[*] Granting PC/SC access to the service account via polkit...")
pcsc_polkit_rule = f'''polkit.addRule(function(action, subject) {{
    if ((action.id == "org.debian.pcsc-lite.access_pcsc" ||
         action.id == "org.debian.pcsc-lite.access_card") &&
        subject.user == "{SERVICE_USER}") {{
        return polkit.Result.YES;
    }}
}});
'''
try:
    with open("/etc/polkit-1/rules.d/49-pi-forensics-pcsc.rules", "w") as f:
        f.write(pcsc_polkit_rule)
    subprocess.run(["systemctl", "restart", "polkit"], check=True, timeout=30)
    print("[+] PC/SC polkit rule installed.")
except Exception as e:
    print(f"[!] Could not install the PC/SC polkit rule ({e}) - SIM/UICC card reads will fail "
          f"with a 'NOT authorized' error until this is applied manually.")

# 2e. Vendor UAC (Unix-like Artifacts Collector, github.com/tclahr/uac,
# Apache License 2.0) for the Live Collection USB feature - the Unix/
# Linux/macOS side of a blank USB drive this app prepares so an examiner
# can run a live/volatile-artifact triage on a separate, running target
# machine. Pure POSIX shell, no install/deps of its own, no build step at
# all (simpler than every other vendored-tool precedent in this file) -
# just a real tagged GitHub release cloned into place and chmod +x'd.
# Pinned to the latest real stable release tag at the time this was
# written (v3.3.0, confirmed via `git ls-remote --tags`, not `main`/HEAD -
# same "pinned known-working version" discipline as mquire/ALEAPP/iLEAPP/
# pysim above). Confirmed live (via UAC's own real, primary-source CLI -
# lib/usage.sh and lib/parse_command_line_arguments.sh at this exact tag,
# not secondhand documentation) that `-f/--output-format none` produces a
# plain output directory instead of its default compressed .tar.gz (so
# this app's own launcher wrapper, live_collection_assets/run_collector.sh,
# never has to extract a tar archive - avoiding path-traversal-via-a-
# crafted-tar-entry as an attack surface entirely) and that `-u/
# --run-as-non-root` degrades gracefully rather than hard-failing when
# root isn't available. The `ir_triage` profile (uac/profiles/
# ir_triage.yaml) is confirmed to exist at this pinned tag.
UAC_REPO = "https://github.com/tclahr/uac"
UAC_TAG = "v3.3.0"
uac_dir = os.path.join(INSTALL_DIR, "live_collection", "uac")
uac_script_path = os.path.join(uac_dir, "uac")
if not os.path.exists(uac_script_path):
    print(f"\n[*] Vendoring UAC {UAC_TAG} (Live Collection USB - Unix/Linux/macOS collector)...")
    try:
        shutil.rmtree(uac_dir, ignore_errors=True)
        os.makedirs(uac_dir, exist_ok=True)
        subprocess.run(["git", "init", "-q"], cwd=uac_dir, check=True, timeout=30)
        subprocess.run(["git", "remote", "add", "origin", UAC_REPO], cwd=uac_dir, check=True, timeout=30)
        clone_res = subprocess.run(
            ["git", "fetch", "--depth", "1", "origin", UAC_TAG],
            cwd=uac_dir, capture_output=True, text=True, timeout=120,
        )
        if clone_res.returncode != 0:
            print(f"[!] Could not fetch UAC (no internet access right now?) - the Live Collection "
                  f"USB feature's Unix/Linux/macOS collector will not be available until this is "
                  f"retried. Error: {clone_res.stderr.strip()[:300]}")
            shutil.rmtree(uac_dir, ignore_errors=True)
        else:
            subprocess.run(["git", "checkout", "-q", "FETCH_HEAD"], cwd=uac_dir, check=True, timeout=30)
            os.chmod(uac_script_path, 0o755)
            print(f"[+] UAC {UAC_TAG} installed to {uac_dir}.")
    except subprocess.TimeoutExpired:
        print(f"[!] UAC vendoring timed out - the Live Collection USB feature's Unix/Linux/macOS "
              f"collector will not be available. Retry manually later: git clone {UAC_REPO} into "
              f"{uac_dir}, checkout {UAC_TAG}, chmod +x uac.")
    except subprocess.CalledProcessError as e:
        print(f"[!] UAC vendoring failed ({e}) - the Live Collection USB feature's Unix/Linux/macOS "
              f"collector will not be available.")


def _download_release_asset(url, dest_path, min_size_bytes, user_agent, sha256=None):
    """Downloads a single GitHub release-asset binary to dest_path - the one
    genuinely new vendoring pattern in this file (UAC/mquire/ALEAPP/iLEAPP/
    pysim above all `git clone`/`fetch` a pinned tag; neither AVML nor
    WinPmem need a build step, they ship real prebuilt binaries as release
    assets instead, so a plain HTTP download is the correct, simpler
    mechanism here). Mirrors download_offline_tiles()'s _download_tile_set()
    (this same file) for its try/except-and-skip tolerance and its own
    urllib.request.Request(...)+urlopen(...) pattern - no new dependency,
    urllib is already imported.

    Writes to a temp path first, renaming into place only once the full
    body has downloaded successfully - a half-written binary is worse than
    a missing one (a missing one is cleanly detected and skipped by the
    collector scripts' own executable-existence checks; a corrupt one would
    fail unpredictably later, on a live target machine, not here). Neither
    AVML nor WinPmem publish a checksums file (confirmed live via a real
    HEAD request against the plausible filenames at both projects before
    this was written), so min_size_bytes (the real, confirmed size of each
    asset) is used as a cheap corruption/redirect-to-an-error-page sanity
    check for those two. `sha256`, added 2026-09-04 when adbsms (which DOES
    publish real checksums) became this function's third caller, is a
    strictly stronger check used instead of the size floor whenever a
    caller has one - min_size_bytes is still enforced first regardless (a
    genuinely truncated download should never even reach the more
    expensive hash computation). Returns True on success, False on any
    failure (never raises)."""
    tmp_path = dest_path + ".partial"
    try:
        req = urllib.request.Request(url, headers={"User-Agent": user_agent})
        with urllib.request.urlopen(req, timeout=60) as resp:
            data = resp.read()
        if len(data) < min_size_bytes:
            print(f"[!] Downloaded asset for {os.path.basename(dest_path)} is only {len(data)} "
                  f"bytes (expected at least {min_size_bytes}) - likely a redirect to an error "
                  f"page, not the real binary. Discarding.")
            return False
        if sha256:
            actual = hashlib.sha256(data).hexdigest()
            if actual != sha256:
                print(f"[!] Downloaded asset for {os.path.basename(dest_path)} has SHA256 "
                      f"{actual}, expected {sha256} - discarding rather than trust a mismatched "
                      f"download.")
                return False
        with open(tmp_path, "wb") as f:
            f.write(data)
        os.replace(tmp_path, dest_path)
        return True
    except Exception as e:
        print(f"[!] Could not download {os.path.basename(dest_path)} ({e}).")
        try:
            os.remove(tmp_path)
        except OSError:
            pass
        return False


# 2f. Vendor AVML (github.com/microsoft/avml, MIT) and WinPmem (github.com/
# Velocidex/WinPmem, Apache-2.0) - optional memory (RAM) acquisition for the
# Live Collection USB feature. Both ship real prebuilt release-asset
# binaries, no build step needed (unlike mquire's cargo build above) - see
# _download_release_asset()'s own docstring for why a plain HTTP download,
# not a git-clone-of-a-tag, is the right mechanism here.
#
# AVML: pinned to v0.20.0 (the real latest tag at the time this was
# written). Two architecture variants are bundled - `avml` (x86_64,
# 7,593,712 bytes) and `avml-aarch64` (6,342,704 bytes, both sizes
# confirmed live via a real HEAD request before this was written) - because
# the eventual TARGET machine's architecture is unknown until the finished
# USB is actually plugged into it; run_collector.sh picks the right one at
# collection time via `uname -m`, not here.
#
# WinPmem: real research initially assumed a simple `winpmem_mini_x64.exe`
# asset existed - it doesn't, under either of WinPmem's two real release
# tags (confirmed live via the GitHub Releases API). The asset actually
# used here, go-winpmem_amd64_1.0-rc2_signed.exe (5,257,728 bytes), is
# pinned to the v4.1.dev1 release specifically (not the older v4.0.rc1,
# despite that one sounding more "released") because v4.1.dev1 is the one
# containing the fix for a documented WinPmem-<4.1 CVE (an out-of-bounds
# write that can disable signed-driver-enforcement) - the same asset file
# also happens to be attached to both releases, but the tag pinned here is
# what determines which one a future re-vendor actually fetches. Renamed to
# the stable local name `winpmem.exe` on download, since the collector
# script only needs one name to invoke, not the verbose real release
# filename.
AVML_TAG = "v0.20.0"
AVML_RELEASES = "https://github.com/microsoft/avml/releases/download"
AVML_ASSETS = {"avml": ("avml", 7_593_712), "avml-aarch64": ("avml-aarch64", 6_342_704)}
WINPMEM_TAG = "v4.1.dev1"
WINPMEM_ASSET_URL = (
    "https://github.com/Velocidex/WinPmem/releases/download/"
    "v4.1.dev1/go-winpmem_amd64_1.0-rc2_signed.exe"
)
WINPMEM_ASSET_MIN_SIZE = 5_000_000

memory_dir = os.path.join(INSTALL_DIR, "live_collection", "memory")
if not os.path.isdir(memory_dir) or not os.listdir(memory_dir):
    print(f"\n[*] Vendoring AVML {AVML_TAG} and WinPmem {WINPMEM_TAG} "
          f"(Live Collection USB - optional memory acquisition)...")
    os.makedirs(memory_dir, exist_ok=True)
    ua = "pi-forensics-suite-installer"
    any_ok = False
    for asset_name, (dest_name, min_size) in AVML_ASSETS.items():
        url = f"{AVML_RELEASES}/{AVML_TAG}/{asset_name}"
        dest = os.path.join(memory_dir, dest_name)
        if _download_release_asset(url, dest, min_size, ua):
            os.chmod(dest, 0o755)
            any_ok = True
    winpmem_dest = os.path.join(memory_dir, "winpmem.exe")
    if _download_release_asset(WINPMEM_ASSET_URL, winpmem_dest, WINPMEM_ASSET_MIN_SIZE, ua):
        any_ok = True
    if any_ok:
        print(f"[+] Memory-acquisition tools vendored to {memory_dir} "
              f"({len(os.listdir(memory_dir))}/3 assets present).")
    else:
        print(f"[!] Could not vendor any memory-acquisition tools (no internet access right now?) "
              f"- Live Collection USB will still work, just without the optional memory-capture "
              f"prompt. Retry by re-running install.py once online.")

# 2g. Vendor pif-companion.apk (Mobile Forensics - non-rooted companion-app
# SMS/Contacts/Call Log extraction). This project's OWN small app (source
# at android_companion/pif_companion_src/, mirroring github.com/gonodono/
# adbsms's own relay-provider design exactly - that project's real source
# was read directly to confirm the mechanism before writing this app's own
# three ContentProvider classes), built with Google's official `android`
# CLI (developer.android.com/tools/agents/android-cli) on a real dev
# machine and committed as a small (~KB-scale) prebuilt binary directly
# into this repo - matching this project's own established scalpel.conf
# precedent (a static asset that ships with the repo needs no extra
# deploy logic, since it's already at INSTALL_DIR once the repo is cloned
# there). Building it via Gradle/AGP on the Pi itself at install time was
# deliberately ruled out - a full Android SDK/Gradle/AGP build is a
# genuinely heavy operation this low-power ARM board's already-documented
# tight storage/CPU budget shouldn't be asked to carry, unlike mquire's
# comparatively lightweight `cargo build` above.
#
# SMS support was originally a separate vendored third-party app
# (adbsms.min, github.com/gonodono/adbsms) fetched via a real download +
# SHA256 check; folded into this same app on 2026-09-04, the same day it
# was first built, once its own relay mechanism was fully understood -
# removing that separate download/dependency entirely rather than
# maintaining two vendored apps for a mechanism this project now owns.
android_companion_dir = os.path.join(INSTALL_DIR, "android_companion_tools")
pif_companion_src = os.path.join(INSTALL_DIR, "android_companion", "pif-companion.apk")
pif_companion_dest = os.path.join(android_companion_dir, "pif-companion.apk")
if not os.path.isfile(pif_companion_dest):
    os.makedirs(android_companion_dir, exist_ok=True)
    if os.path.isfile(pif_companion_src):
        shutil.copy2(pif_companion_src, pif_companion_dest)
        print(f"[+] pif-companion.apk vendored to {pif_companion_dest}.")
    else:
        print(f"[!] android_companion/pif-companion.apk not found in this repo checkout - the "
              f"companion-app Contacts/Call Log extraction feature will not be available. This "
              f"should always be present in a real clone of the repo; check for a shallow/partial "
              f"checkout if it's missing.")

# 3. Directory Ownership Setup
print(f"\n[*] Setting directory permissions on {INSTALL_DIR} for '{SERVICE_USER}'...")
subprocess.run(["chown", "-R", f"{SERVICE_USER}:{SERVICE_USER}", INSTALL_DIR], check=True)

# 4. Scoped Sudoers Configuration
print("\n[*] Installing scoped sudoers configuration...")
sudoers_path = "/etc/sudoers.d/pi-forensics"

# Packages the Advanced Settings > Tool Versions "Install" button can trigger
# via apt-get. Must match TOOL_INSTALLABLE_PACKAGES in app.py - each gets an
# exact sudoers line below rather than a wildcard, so this can't be used to
# install anything beyond this known, reviewed list.
INSTALLABLE_TOOL_PACKAGES = [
    "dc3dd", "dcfldd", "gddrescue", "ewf-tools", "afflib-tools", "testdisk",
    "sleuthkit", "libimage-exiftool-perl", "binwalk",
    "clamav", "hashdeep", "adb", "libimobiledevice-utils", "smartmontools", "wvkbd",
    "extundelete", "foremost", "scalpel",
    # Were in the app's TOOL_INSTALLABLE_PACKAGES but not here, so their
    # Install button always failed at sudo (2026-09-23 inventory).
    "ffmpeg", "tesseract-ocr",
]
install_lines = ", \\\n".join(f"/usr/bin/apt-get install -y {pkg}" for pkg in INSTALLABLE_TOOL_PACKAGES)

# NOPASSWD is limited to exactly the binaries/invocations app.py uses via
# sudo. Where a command could otherwise do more than intended (systemctl,
# apt-get), the sudoers line pins the exact arguments rather than granting
# the whole binary - e.g. "systemctl restart pi-forensics.service" is
# allowed, but "systemctl restart anything-else" is not.
#
# /usr/bin/setfacl is unqualified (like mount/sshfs/nmcli above) since its
# legitimate argument - the device path being previewed - is examiner-
# selected and too variable to pin exactly; the real security boundary is
# app-level (is_valid_block_device_or_partition() in core/paths.py), which
# only ever lets a whitelisted /dev/sd*|nvme*|mmcblk* whole-disk-or-
# partition path reach this command, and setfacl is only ever asked to
# grant read (never write) on a device that's already hardware read-only
# via the udev blockdev --setro rule regardless.
#
# getfacl (unlike setfacl) needs no sudo grant at all - confirmed live that
# an unprivileged read of a file's ACL/xattrs works regardless of the
# file's own rwx bits for `other` (standard Unix metadata-visibility
# semantics, distinct from data-access permission), even against a
# root:disk-owned device node with no `other` access. Used unprivileged by
# _device_preview_startup_reconciliation() (routes/image_browser.py) to
# detect a stray read-ACL grant left over from a crashed/restarted process,
# mirroring LUKS's own startup loop-device reconciliation.
#
# /usr/sbin/cryptsetup is DELIBERATELY pinned to two exact verbs
# (luksOpen/luksClose), NOT granted unqualified like setfacl above - unlike
# setfacl's device-path argument (genuinely too variable to pin), the
# *verb* cryptsetup is invoked with is a small, fixed set this app only
# ever needs two of, and cryptsetup has genuinely destructive subcommands
# (luksFormat, luksErase, reencrypt) with no setfacl equivalent - an
# unqualified grant would shift the entire safety burden onto "no future
# code change ever lets a bad argument reach a bare `sudo cryptsetup`
# call." Pinning the verb here mirrors this file's own existing
# `/bin/chown -R {SERVICE_USER} *`-style precedent (pin the fixed prefix,
# wildcard only the variable trailing argument) rather than setfacl's
# fully-unqualified one. /sbin/losetup is similarly pinned even though its
# own action space is much less dangerous (attach/detach a loop node,
# no data destruction) - cheap to tighten the same way, and its `-d`
# argument is always a path this app's own prior losetup call itself
# returned, never client-supplied, matching how _dislocker_lock()'s
# mount_dir is already trusted the same way. isLuks needs no sudo grant at
# all - LUKS detection uses blkid (already granted below) and a direct
# unprivileged file read, never cryptsetup itself.
#
# Tightened 2026-08-23 (Informational finding from the 2026-08-22 security
# audit): "luksOpen *" and "luksClose *" as originally written didn't
# actually match this comment's own stated intent - sudo's fnmatch-style
# `*` matches ANY text including spaces, so a single trailing `*` wildcards
# the ENTIRE rest of the command line, not just "the variable trailing
# argument" the comment above describes. Nothing reachable today can
# exploit this (routes/acquisition.py's _luks_unlock()/_luks_lock() build
# every argument server-side, confirmed by reading both functions before
# writing this fix), but the grant itself provided no structural backstop
# if that ever changed. Both patterns are now anchored on both sides
# instead of trailing off into an open wildcard: luksOpen's mapper-name
# argument and trailing "-d -" flags are pinned literally (only the source
# path - which is legitimately either a /dev/* device or an arbitrary
# already-validated evidence file, so it can't be pinned to one shape -
# stays wildcarded), and luksClose's sole argument is pinned to the app's
# own real mapper-name prefix (LUKS_MAPPER_PREFIX, routes/acquisition.py)
# with no free-floating wildcard left at all. Verified live (this file's
# own mandatory discipline for any sudoers change) that the tightened
# patterns still match the exact real command lines
# _luks_unlock()/_luks_lock() build, and that a deliberately malformed
# variant (extra trailing arguments after "-d -") is correctly rejected by
# sudo before ever reaching cryptsetup.
#
# VeraCrypt (2026-08-26, gap-closing round) reuses this exact same
# cryptsetup binary and verb-pinning discipline - confirmed live that
# cryptsetup 2.7.5 (this station's real installed version) has NATIVE
# VeraCrypt-format support built in (`open --type tcrypt --veracrypt`),
# so no new binary/package dependency was needed at all (the real
# `veracrypt` CLI is confirmed NOT in Debian's mainline ARM64 repo; a
# throwaway `tcplay` install - never shipped, only used to build a real
# test container for this verification - confirmed cryptsetup can open
# what it creates). --veracrypt-pim is ALWAYS present in the real command
# (0 when not specified by the examiner, a real valid value, never
# omitted) specifically so this grant can be ONE fully-anchored pattern
# rather than two variants with/without a PIM segment - the two wildcarded
# segments (PIM value, source path) are separated by the literal "-r -q"
# tokens on both sides, giving each `*` real anchoring text immediately
# before and after it, the same principle the LUKS patterns above already
# rely on. Verified live the same mandatory way: the real generated
# command line matches this pattern, and a deliberately malformed variant
# is rejected.
# MTP fallback acquisition (2026-09-05) - jmtpfs's device-listing invocation
# (`-l`) takes no arguments at all, so it's granted completely unqualified
# with no wildcard whatsoever, the narrowest possible grant. Its own mount
# invocation is anchored the identical way bindfs's own grant already is
# (fix every flag this app's code ever passes - -o ro,allow_other never
# varies - wildcard only the truly variable -device=<bus>,<dev> selector and
# the trailing, always server-generated staging mountpoint). The recursive
# copy off that mount (`cp -a`) needed its own new grant too - anchored the
# same "fix the one flag actually used, wildcard only the two always
# server-generated/validated path arguments" way this app's own pre-
# existing chown -R/chgrp -R grants already are, since cp itself has no
# small fixed verb set the way cryptsetup does to anchor more tightly than
# that.
# F2FS filesystem browsing (2026-09-05) - bindfs's own flag shape has no
# small fixed verb set the way cryptsetup does (luksOpen/luksClose), so this
# anchors every fixed flag this app's own code ever passes
# (--force-user/--force-group are always the exact running service account,
# -p 0555/-r/-o allow_other never vary) and wildcards only the trailing
# <source> <dest> path pair - both always server-generated, absolute paths
# under either .f2fs_mounts/ (an install-local staging directory) or the
# examiner's own destination folder, never attacker-controlled in a way
# that could start with a dash and be mis-parsed as another flag.
# Live Collection USB (2026-08-31) - this app's first-ever deliberate
# write to a raw block device it doesn't already treat as evidence (every
# other operation forces one read-only via the udev rule below). wipefs/
# sfdisk/mkfs.exfat have no benign subset the way cryptsetup does - the
# WHOLE command is destructive by design - so instead of an unqualified
# grant like blockdev/mount above, each is pinned tighter than even the
# LUKS/VeraCrypt anchored-wildcard pattern: `/dev/sd[a-z]` is a bracket
# character CLASS (a real, standard sudoers/fnmatch feature), not a bare
# `*` wildcard - it can only ever match exactly one additional lowercase
# letter, nothing else, so there's no way for it to swallow extra
# arguments the way an unanchored trailing `*` could. mkfs.exfat's
# partition argument needs no wildcard at all beyond that same single
# letter, since this app only ever creates exactly one partition, always
# numbered 1. The device path reaching any of these three is validated
# server-side via is_valid_block_device() (core/paths.py) before it ever
# reaches a sudo call, exactly like every other device-accepting route
# already does. Verified live the same mandatory way as every other
# sudoers change in this file: simulated before trusting, validated with
# `visudo -c -f` on a temp copy before installing, re-validated with a
# full `visudo -c` sweep after.
sudoers_content = f"""{SERVICE_USER} ALL=(ALL) NOPASSWD: \\
/usr/sbin/blockdev, /sbin/blockdev, \\
/usr/sbin/smartctl, \\
/bin/mount, /bin/umount, /bin/mkdir, \\
/usr/bin/udevil, /usr/bin/pkill, \\
/usr/bin/smbclient, /usr/sbin/showmount, /usr/bin/sshfs, /usr/bin/nmcli, /usr/bin/setfacl, \\
/usr/bin/dcfldd, /usr/bin/dc3dd, /usr/bin/ddrescue, \\
/usr/bin/ewfacquire, /usr/bin/ewfexport, /usr/bin/ewfinfo, /usr/bin/dd, /usr/bin/photorec, \\
/usr/bin/extundelete, /usr/bin/foremost, /usr/bin/scalpel, /usr/bin/testdisk, \\
/sbin/dislocker, /usr/bin/dislocker, /sbin/blkid, /usr/sbin/blkid, \\
/usr/sbin/cryptsetup luksOpen * pif_luks_* -d -, /usr/sbin/cryptsetup luksClose pif_luks_*, \\
/usr/sbin/cryptsetup open --type tcrypt --veracrypt --veracrypt-pim * -r -q * pif_veracrypt_* -d -, \\
/usr/sbin/cryptsetup close pif_veracrypt_*, \\
/sbin/losetup -o * --show -f *, /sbin/losetup -d /dev/loop*, /sbin/losetup -a, \\
/sbin/wipefs -a /dev/sd[a-z], /sbin/sfdisk /dev/sd[a-z], /sbin/mkfs.exfat -n PIF_COLLECT /dev/sd[a-z]1, \\
/usr/bin/bindfs --force-user={SERVICE_USER} --force-group={SERVICE_USER} -p 0555 -r -o allow_other *, \\
/usr/bin/jmtpfs -l, \\
/usr/bin/jmtpfs -device=* -o ro\\,allow_other *, \\
/bin/cp -a * *, \\
/bin/chown -R {SERVICE_USER} *, \\
/bin/chgrp -R {SERVICE_USER} *, \\
/sbin/reboot, /sbin/poweroff, \\
/usr/local/sbin/pif-priv, \\
/bin/systemctl restart pi-forensics.service, \\
/bin/systemctl reload nginx, \\
/bin/cp * {os.path.join(SSL_DIR, "pi-forensics.crt")}, \\
/bin/cp * {os.path.join(SSL_DIR, "pi-forensics.key")}, \\
/bin/chmod 600 {os.path.join(SSL_DIR, "pi-forensics.key")}, \\
/usr/bin/apt-get update, \\
/usr/bin/apt-get upgrade -y, \\
{install_lines}
"""

# The pif-priv privileged helper (2026-09-23 - see tools/pif_priv/pif_priv.py).
# Installed as a root-owned COPY, never run from INSTALL_DIR: the repo is
# writable by the service account, so executing it from there as root would
# let that account edit what root runs. (Consequence: a git pull does not
# update the installed helper - re-run install.py for that.) Its config is
# root-owned for the same reason; the helper refuses a config it could not
# trust. Granted ALONGSIDE the older per-tool lines above during migration;
# those are removed once every migrated path is verified on the station.
PIF_PRIV_SRC = os.path.join(INSTALL_DIR, "tools", "pif_priv", "pif_priv.py")
PIF_PRIV_DEST = "/usr/local/sbin/pif-priv"
PIF_PRIV_CONFIG_DIR = "/etc/pi-forensics"
print("\n[*] Installing the pif-priv privileged helper...")
shutil.copyfile(PIF_PRIV_SRC, PIF_PRIV_DEST)
os.chown(PIF_PRIV_DEST, 0, 0)
os.chmod(PIF_PRIV_DEST, 0o755)
os.makedirs(PIF_PRIV_CONFIG_DIR, exist_ok=True)
os.chown(PIF_PRIV_CONFIG_DIR, 0, 0)
os.chmod(PIF_PRIV_CONFIG_DIR, 0o755)
with open(os.path.join(PIF_PRIV_CONFIG_DIR, "priv.conf"), "w") as f:
    json.dump({"service_user": SERVICE_USER, "evidence_root": "/mnt", "install_dir": INSTALL_DIR}, f, indent=2)
os.chown(os.path.join(PIF_PRIV_CONFIG_DIR, "priv.conf"), 0, 0)
os.chmod(os.path.join(PIF_PRIV_CONFIG_DIR, "priv.conf"), 0o644)

# Validate BEFORE installing (2026-09-23). This used to write the live
# sudoers file directly - one malformed line and sudo refuses to run at all,
# for everything, which on this station is a lockout. Now: write a temp
# file, `visudo -c -f` it, and only then move it into place.
sudoers_tmp = sudoers_path + ".pif-new"
with open(sudoers_tmp, "w") as f:
    f.write(sudoers_content)
os.chmod(sudoers_tmp, 0o440)
check = subprocess.run(["visudo", "-c", "-f", sudoers_tmp], capture_output=True, text=True)
if check.returncode != 0:
    os.remove(sudoers_tmp)
    print(f"[!] The generated sudoers file failed validation - NOT installed, existing file left untouched:\n"
          f"{check.stdout}{check.stderr}")
    sys.exit(1)
os.replace(sudoers_tmp, sudoers_path)

# 5. Global Udev USB Read-Only Rule
print("\n[*] Configuring global USB read-only udev rules...")
udev_path = "/etc/udev/rules.d/99-usb-read-only.rules"
# NVMe and SD/eMMC media are forced read-only too (2026-09-23 review - the
# rule used to match sd* only, while the acquisition routes accept
# nvme*/mmcblk* sources). Those two classes can also be the station's OWN
# boot disk (mmcblk0 on an SD-booted Pi; NVMe on a Pi 5 booting from it),
# and setro on the running root disk must never happen - so they go through
# a helper that skips whichever disk holds /, /boot or /boot/firmware.
# The boot disk is found from the mounted filesystems' device numbers
# (mountpoint -d + /sys/dev/block), not from findmnt's SOURCE: on a Pi booted
# without an initramfs / is mounted as "/dev/root", which lsblk can't resolve,
# and udev's coldplug runs before /boot/firmware is mounted - so the old
# SOURCE-based check matched nothing and set the station's own SD card
# (mmcblk0) read-only at every boot (seen on pihost, 2026-11-21). If the disk
# holding / can't be identified at all, the helper does nothing: the drive
# then shows its real (writable) state, and acquisition refuses to start from
# it, which is the safe failure.
UDEV_SETRO_HELPER_SCRIPT = '''#!/bin/sh
# Installed by pi-forensics install.py. Called by udev with a kernel device
# name (sdb, nvme0n1, mmcblk1p1...). Forces it read-only unless it is, or is
# a partition of, the disk holding this system's /, /boot or /boot/firmware.
PATH="${PIF_TEST_PATH:-/usr/sbin:/usr/bin:/sbin:/bin}"
SYS="${PIF_TEST_SYSFS:-/sys}"
dev="$1"
case "$dev" in ""|*/*) exit 0 ;; esac
root_found=0
for mp in / /boot /boot/firmware; do
    majmin=$(mountpoint -d "$mp" 2>/dev/null) || continue
    node=$(readlink -f "$SYS/dev/block/$majmin" 2>/dev/null) || continue
    [ -n "$node" ] && [ -d "$node" ] || continue
    [ -e "$node/partition" ] && node=$(dirname "$node")
    disk=$(basename "$node")
    [ "$mp" = / ] && root_found=1
    case "$dev" in "$disk"|"$disk"[0-9]*|"$disk"p[0-9]*) exit 0 ;; esac
done
[ "$root_found" = 1 ] || exit 0
exec blockdev --setro "/dev/$dev"
'''
udev_setro_helper = "/usr/local/sbin/pif-udev-setro"
with open(udev_setro_helper, "w") as f:
    f.write(UDEV_SETRO_HELPER_SCRIPT)
os.chmod(udev_setro_helper, 0o755)
udev_content = (
    f'ACTION=="add", SUBSYSTEM=="block", KERNEL=="sd[a-z]", RUN+="{udev_setro_helper} %k"\n'
    f'ACTION=="add", SUBSYSTEM=="block", KERNEL=="sd[a-z][0-9]*", RUN+="{udev_setro_helper} %k"\n'
    f'ACTION=="add", SUBSYSTEM=="block", KERNEL=="nvme[0-9]*n[0-9]*", RUN+="{udev_setro_helper} %k"\n'
    f'ACTION=="add", SUBSYSTEM=="block", KERNEL=="mmcblk[0-9]*", RUN+="{udev_setro_helper} %k"\n'
)
with open(udev_path, "w") as f:
    f.write(udev_content)
subprocess.run(["udevadm", "control", "--reload-rules"], check=True)
subprocess.run(["udevadm", "trigger"], check=True)
subprocess.run(["udevadm", "settle"], check=False)


def _station_boot_disk():
    """Kernel name of the disk holding / (mmcblk0, sda, nvme0n1), or None."""
    try:
        st_dev = os.stat("/").st_dev
        node = os.path.realpath(f"/sys/dev/block/{os.major(st_dev)}:{os.minor(st_dev)}")
        if os.path.exists(os.path.join(node, "partition")):
            node = os.path.dirname(node)
        return os.path.basename(node) if os.path.isdir(node) else None
    except OSError:
        return None


# An earlier rule (any sd* disk, and the SOURCE-based helper above) could
# leave the station's own boot disk flagged read-only; clear that flag on it
# and its partitions only. Evidence drives are never touched here.
_boot_disk = _station_boot_disk()
if _boot_disk:
    _boot_sys = f"/sys/block/{_boot_disk}"
    for _name in [_boot_disk] + sorted(n for n in os.listdir(_boot_sys) if n.startswith(_boot_disk)):
        try:
            with open(os.path.join(_boot_sys, "" if _name == _boot_disk else _name, "ro")) as _f:
                _is_ro = _f.read().strip() == "1"
        except OSError:
            continue
        if _is_ro:
            print(f"    - Station boot disk /dev/{_name} was flagged read-only; clearing it.")
            subprocess.run(["blockdev", "--setrw", f"/dev/{_name}"], check=False)

# 5a. Enable FUSE allow_other for SFTP network mounting
# sshfs mounts run as root (via sudo, see app.py's mount_network()), but
# every other part of this app (dc3dd, the file explorer, etc.) runs
# unprivileged - without allow_other in the mount options (already set by
# app.py) AND user_allow_other enabled system-wide here, those processes
# would get permission-denied trying to read into an otherwise-successful
# mount. Handles all three states: line absent, line present but
# commented out, line already active.
print("\n[*] Enabling FUSE allow_other for SFTP network mounting...")
fuse_conf_path = "/etc/fuse.conf"
fuse_conf_lines = []
if os.path.exists(fuse_conf_path):
    with open(fuse_conf_path, "r") as f:
        fuse_conf_lines = f.readlines()

found_enabled = False
for i, line in enumerate(fuse_conf_lines):
    stripped = line.strip()
    if stripped == "user_allow_other":
        found_enabled = True
        break
    if stripped == "#user_allow_other":
        fuse_conf_lines[i] = "user_allow_other\n"
        found_enabled = True
        break

if not found_enabled:
    fuse_conf_lines.append("user_allow_other\n")

with open(fuse_conf_path, "w") as f:
    f.writelines(fuse_conf_lines)

# 5b. Optional: nginx + self-signed TLS reverse proxy
# Without this, gunicorn is reachable directly over plain HTTP - Basic Auth
# credentials go over the wire unencrypted. With it, nginx terminates TLS
# and gunicorn only listens on loopback, where nginx proxies to it.
print("\n[?] TLS Reverse Proxy Setup")
print("    Without TLS, login credentials are sent over plain HTTP on your network.")
tls_choice = input("    Set up nginx + a self-signed TLS certificate now? [Y/n]: ").strip().lower()
USE_TLS = tls_choice in ('', 'y', 'yes')

NGINX_SITE = "/etc/nginx/sites-available/pi-forensics"
NGINX_ENABLED = "/etc/nginx/sites-enabled/pi-forensics"
NGINX_DEFAULT_ENABLED = "/etc/nginx/sites-enabled/default"

if USE_TLS:
    print("\n[*] Generating self-signed TLS certificate...")
    os.makedirs(SSL_DIR, exist_ok=True)
    cert_path = os.path.join(SSL_DIR, "pi-forensics.crt")
    key_path = os.path.join(SSL_DIR, "pi-forensics.key")
    # keyUsage/extendedKeyUsage=serverAuth: openssl req -x509 leaves these
    # off by default (and marks the cert CA:TRUE), which real browsers -
    # Chrome/Windows in particular - increasingly refuse to trust for TLS
    # even after it's correctly imported into Trusted Root. Confirmed live
    # as the actual cause of a "still not secure after installing the
    # cert" report against the Settings > Security & Privacy "Generate"
    # feature's own cert (same openssl req -x509 pattern); fixed there and
    # mirrored here so a fresh install doesn't ship the same defect.
    subprocess.run([
        "openssl", "req", "-x509", "-newkey", "rsa:4096", "-nodes",
        "-keyout", key_path, "-out", cert_path,
        "-days", "825", "-subj", "/CN=pi-forensics.local",
        "-addext", "keyUsage=critical,digitalSignature,keyEncipherment,keyCertSign",
        "-addext", "extendedKeyUsage=serverAuth"
    ], check=True)
    os.chmod(key_path, 0o600)
    print(f"[+] Certificate written to {cert_path} / {key_path}")
    print("    Self-signed - browsers will warn on first visit; accept/pin it per client device,")
    print("    or replace these files with a properly trusted certificate later.")

    print("\n[*] Installing nginx site configuration...")
    # Matches pi-forensics.conf shipped in this repo - kept inline here so
    # install.py doesn't depend on a companion file existing at a specific
    # relative path when cloned.
    nginx_conf = """# Pi Forensics Suite - TLS reverse proxy
# Authentication is enforced by app.py (not nginx) so the local kiosk and
# health checks on 127.0.0.1 work without an extra Basic-Auth prompt.

# HTTP -> HTTPS
server {
    listen 80 default_server;
    listen [::]:80 default_server;
    server_name _;
    return 301 https://$host$request_uri;
}

# HTTPS - SSL termination & reverse proxy to gunicorn
server {
    listen 443 ssl http2 default_server;
    listen [::]:443 ssl http2 default_server;
    server_name _;

    ssl_certificate     /etc/ssl/pi-forensics/pi-forensics.crt;
    ssl_certificate_key /etc/ssl/pi-forensics/pi-forensics.key;

    ssl_protocols TLSv1.2 TLSv1.3;
    ssl_ciphers HIGH:!aNULL:!MD5;
    ssl_prefer_server_ciphers on;
    ssl_session_cache shared:SSL:10m;
    ssl_session_timeout 1d;

    add_header Strict-Transport-Security "max-age=31536000; includeSubDomains" always;
    add_header X-Content-Type-Options nosniff always;
    add_header X-Frame-Options SAMEORIGIN always;
    add_header Referrer-Policy same-origin always;
    add_header X-XSS-Protection "1; mode=block" always;

    # Request bodies: just above the largest per-endpoint limit the app enforces
    # itself (core/config.py REQUEST_BODY_ENDPOINT_MAX_BYTES - a config restore,
    # 256 MiB). It used to be 0 (unlimited): nginx buffers a body to disk before
    # the app sees it, so one endless unauthenticated POST could fill the SD card.
    client_max_body_size 260m;

    location / {
        proxy_pass http://127.0.0.1:5000;
        proxy_http_version 1.1;
        proxy_set_header Host $host;
        proxy_set_header X-Real-IP $remote_addr;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto $scheme;
        proxy_set_header Upgrade $http_upgrade;
        proxy_set_header Connection "upgrade";

        # Live acquisition progress streams without buffering delay
        proxy_buffering off;
        proxy_read_timeout 3600s;
        proxy_send_timeout 3600s;
    }
}
"""
    with open(NGINX_SITE, "w") as f:
        f.write(nginx_conf)

    if os.path.exists(NGINX_DEFAULT_ENABLED) or os.path.islink(NGINX_DEFAULT_ENABLED):
        os.remove(NGINX_DEFAULT_ENABLED)
    if os.path.exists(NGINX_ENABLED) or os.path.islink(NGINX_ENABLED):
        os.remove(NGINX_ENABLED)
    os.symlink(NGINX_SITE, NGINX_ENABLED)

    test_res = subprocess.run(["nginx", "-t"], capture_output=True, text=True)
    if test_res.returncode != 0:
        print(f"[!] nginx config test failed, TLS proxy NOT enabled:\n{test_res.stderr}")
        USE_TLS = False
    else:
        subprocess.run(["systemctl", "enable", "--now", "nginx"], check=True)
        subprocess.run(["systemctl", "reload", "nginx"], check=True)
        print("[+] nginx TLS reverse proxy enabled.")
else:
    print("    Skipping TLS setup. gunicorn will be reachable directly over plain HTTP.")
    print("    You can run this installer again later, or set up TLS manually - see README.md.")

# 5c. Optional: offline OpenStreetMap tile cache
# The Geolocation Viewer (File Explorer / Reporting) renders KML placemarks on a Leaflet map.
# The map *library* is vendored locally (static/vendor/leaflet/ - works with zero internet), but
# the map *imagery* itself is normally fetched live from tile.openstreetmap.org, which just shows
# blank/gray squares (pins still render, just with no background map) on a station with no internet
# after this install finishes. These helpers do a one-time, best-effort local tile cache, downloaded
# now while there IS internet, for stations that will be offline later.


def _latlon_to_tile_xy(lat, lon, zoom):
    """Convert WGS84 lat/lon to slippy-map tile x/y at a zoom level (standard OSM XYZ scheme)."""
    lat = max(min(lat, 85.05112878), -85.05112878)  # Web Mercator's valid latitude range
    lat_rad = math.radians(lat)
    n = 2 ** zoom
    x = int((lon + 180.0) / 360.0 * n)
    y = int((1.0 - math.log(math.tan(lat_rad) + 1.0 / math.cos(lat_rad)) / math.pi) / 2.0 * n)
    return max(0, min(n - 1, x)), max(0, min(n - 1, y))


def _tile_range_for_bbox(min_lon, min_lat, max_lon, max_lat, zoom):
    """Inclusive (x_min, x_max, y_min, y_max) tile range covering a lon/lat box at a zoom level."""
    x1, y1 = _latlon_to_tile_xy(max_lat, min_lon, zoom)  # north-west corner
    x2, y2 = _latlon_to_tile_xy(min_lat, max_lon, zoom)  # south-east corner
    return min(x1, x2), max(x1, x2), min(y1, y2), max(y1, y2)


# Source for the offline cache, replacing tile.openstreetmap.org (2026-09-14).
#
# This step used to pre-download OSM tiles, which was an outright violation of
# OpenStreetMap's own tile usage policy - it forbids, in its own words, "Bulk
# download ('scrape') tiles or offer prefetch features", "Pre-seeding large
# areas or multiple zoom levels in advance", and states plainly that "Offline
# use is not permitted on tile.openstreetmap.org". That is exactly what this
# function did, and it is why the step never once completed successfully on a
# real install: OSM was correctly blocking it every time.
#
# USGS's National Map is used instead. Its terms are the opposite situation:
# the data is a US government work, explicitly "free and in the public domain"
# with "no restrictions" on use or download, so caching it locally is precisely
# what it is published for. Attribution is still credited in the UI, per USGS's
# requested form ("U.S. Geological Survey, National Geospatial Program"). The
# per-request delay below is kept anyway - being a polite client of a public
# service is worth doing whether or not a policy compels it.
#
# Two real differences from the OSM scheme, both confirmed against the live
# service rather than assumed:
#   - The request path is /tile/{z}/{y}/{x} - ROW before COLUMN, ArcGIS's own
#     convention, the reverse of the {z}/{x}/{y} an OSM-style service uses.
#     Tiles are still STORED as {z}/{x}/{y} on disk, the layout the frontend
#     and the PDF exporter already read, so only the fetch order differs.
#   - Coverage stops at zoom 16. z16 returns real imagery; z17 and beyond
#     return a hard 404 (verified across 14/15/16/17/18/19).
USGS_OFFLINE_TILE_SERVICE = "USGSTopo"
USGS_OFFLINE_TILE_MAX_ZOOM = 16


def _download_tile_set(base_dir, tiles, user_agent, delay_seconds):
    """Download (z, x, y) tiles to base_dir/{z}/{x}/{y}.jpg, skipping ones already on disk.
    A single failed tile is counted and skipped, never raised - a flaky connection mid-run
    shouldn't abort the whole install, matching the MVT IOC download's non-fatal precedent above.

    Returns (downloaded, skipped_existing, failed, gave_up). `gave_up` is set when a long
    unbroken run of consecutive failures suggests the network - not one bad tile - is the
    problem, so a station with no route to the service doesn't sit through thousands of
    pointless timeouts before the install can continue."""
    downloaded = skipped_existing = failed = 0
    consecutive_failures = 0
    gave_up = False
    total = len(tiles)
    for i, (z, x, y) in enumerate(tiles):
        if gave_up:
            failed += 1
            continue
        out_dir = os.path.join(base_dir, str(z), str(x))
        out_path = os.path.join(out_dir, f"{y}.jpg")
        if os.path.exists(out_path):
            skipped_existing += 1
        else:
            # Note the y/x order here - see USGS_OFFLINE_TILE_SERVICE's comment above.
            url = (f"https://basemap.nationalmap.gov/arcgis/rest/services/"
                   f"{USGS_OFFLINE_TILE_SERVICE}/MapServer/tile/{z}/{y}/{x}")
            try:
                req = urllib.request.Request(url, headers={"User-Agent": user_agent})
                with urllib.request.urlopen(req, timeout=10) as resp:
                    data = resp.read()
                os.makedirs(out_dir, exist_ok=True)
                with open(out_path, "wb") as f:
                    f.write(data)
                downloaded += 1
                consecutive_failures = 0
            except Exception:
                failed += 1
                consecutive_failures += 1
                if consecutive_failures >= 25:
                    gave_up = True
        if gave_up:
            print(f"    ... stopped at tile {i + 1}/{total} - 25 consecutive failures, which "
                  f"points at this station's own connectivity to basemap.nationalmap.gov rather "
                  f"than any one bad tile. Whatever downloaded before this point is still saved "
                  f"and usable.")
        elif (i + 1) % 200 == 0 or (i + 1) == total:
            print(f"    ... {i + 1}/{total} tiles processed ({downloaded} downloaded, "
                  f"{skipped_existing} already cached, {failed} failed)")
        time.sleep(delay_seconds)
    return downloaded, skipped_existing, failed, gave_up


def download_offline_tiles(install_dir):
    tiles_dir = os.path.join(install_dir, "static", "vendor", "offline_tiles")
    os.makedirs(tiles_dir, exist_ok=True)
    # An honest, identifying User-Agent and a per-request delay - not required by USGS's own
    # public-domain terms the way OSM's policy demanded them, but correct behavior toward any
    # public service, and it keeps this a small one-time cache rather than a scraping tool.
    user_agent = "PiForensicsSuite/1.0 (offline tile cache; +https://github.com/n0sfs/pi-forensics)"
    delay = 0.2

    # Always cache a small global overview (zoom 0-5, 1,365 tiles, a few minutes) - enough on its
    # own to place a pin's rough country/continent location on a real map background, regardless
    # of where evidence coordinates turn out to be from.
    print("\n[*] Downloading global overview tiles (zoom 0-5, 1,365 tiles, a few minutes)...")
    overview_tiles = [(z, x, y) for z in range(0, 6) for x in range(2 ** z) for y in range(2 ** z)]
    d, s, f, overview_gave_up = _download_tile_set(tiles_dir, overview_tiles, user_agent, delay)
    print(f"[+] Global overview: {d} downloaded, {s} already cached, {f} failed.")
    max_zoom_achieved = 5

    if d + s == 0:
        print("\n[!] No tiles were actually obtained (unreachable) - not writing an "
              "offline tile cache. The Geolocation Viewer will behave exactly as it did before "
              "this step: pins with no map background when this station has no internet.")
        return

    if overview_gave_up:
        print("\n[!] Gave up partway through the overview download - skipping "
              "the optional regional download too. What was already "
              "downloaded/cached above is still saved and usable.")
    else:
        # Optional second tier: deeper zoom for one specific region, for stations that know
        # roughly where they'll be used. Kept as a separate opt-in, not the default - most
        # installs likely just want the fast/free global overview above.
        print("\n[?] Optional: deeper zoom coverage for a specific region")
        print("    If you know roughly where this station will be used, you can also cache more")
        print("    detailed tiles (city/street level) for just that area. Get a bounding box from")
        print("    a site like bboxfinder.com (draw a box there, copy the 4 numbers it shows).")
        print("    Note: USGS coverage is the United States and its territories - a box outside")
        print("    that will download tiles that are simply blank at these zoom levels.")
        bbox_input = input("    Bounding box as 'min_lon,min_lat,max_lon,max_lat' (blank to skip): ").strip()

        if not bbox_input:
            print("    Skipped - global overview only.")
        else:
            try:
                min_lon, min_lat, max_lon, max_lat = (float(v.strip()) for v in bbox_input.split(","))
                if not (-180 <= min_lon < max_lon <= 180 and -90 <= min_lat < max_lat <= 90):
                    raise ValueError("out of range")
            except Exception:
                print("[!] Could not parse that bounding box - skipping regional tile download.")
            else:
                zoom_input = input(f"    Max zoom for this region (6-{USGS_OFFLINE_TILE_MAX_ZOOM}, "
                                   f"higher = more detail/tiles) [default: 13]: ").strip()
                try:
                    requested_max_zoom = (max(6, min(USGS_OFFLINE_TILE_MAX_ZOOM, int(zoom_input)))
                                          if zoom_input else 13)
                except ValueError:
                    requested_max_zoom = 13

                # Hard cap on regional tile count, independent of requested zoom - a large box at a
                # high zoom could otherwise ask for millions of tiles. Builds up level-by-level and
                # stops (rather than erroring) once the next zoom level would exceed the cap, so the
                # install always finishes with whatever depth actually fit.
                REGION_TILE_CAP = 20000
                region_tiles = []
                achieved_zoom = 5
                for z in range(6, requested_max_zoom + 1):
                    x_min, x_max, y_min, y_max = _tile_range_for_bbox(min_lon, min_lat, max_lon, max_lat, z)
                    level_tiles = [(z, x, y) for x in range(x_min, x_max + 1) for y in range(y_min, y_max + 1)]
                    if len(region_tiles) + len(level_tiles) > REGION_TILE_CAP:
                        print(f"    Stopping at zoom {achieved_zoom} - zoom {z} would exceed the "
                              f"{REGION_TILE_CAP}-tile regional cap for this box.")
                        break
                    region_tiles.extend(level_tiles)
                    achieved_zoom = z

                if not region_tiles:
                    print("[!] That box didn't yield any tiles at zoom 6 - skipping regional download.")
                else:
                    est_minutes = round(len(region_tiles) * delay / 60, 1)
                    print(f"\n[*] Downloading regional tiles (zoom 6-{achieved_zoom}, "
                          f"{len(region_tiles)} tiles, ~{est_minutes} min)...")
                    d, s, f, region_gave_up = _download_tile_set(tiles_dir, region_tiles, user_agent, delay)
                    print(f"[+] Regional coverage: {d} downloaded, {s} already cached, {f} failed.")
                    if region_gave_up:
                        print("[!] Gave up partway through the regional download - the manifest will "
                              "still only credit the global overview's zoom level, to stay honest "
                              "about what's confirmed fully present (whatever regional tiles did "
                              "download before that point are still saved and will still be used).")
                    else:
                        max_zoom_achieved = achieved_zoom

    manifest = {
        "max_zoom": max_zoom_achieved,
        "generated_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
    }
    with open(os.path.join(tiles_dir, "manifest.json"), "w") as f:
        json.dump(manifest, f, indent=2)
    print(f"\n[+] Offline tile cache ready (max zoom {max_zoom_achieved}). The Geolocation Viewer "
          f"will fall back to it automatically whenever a live map tile can't be reached.")


print("\n[?] Offline Map Imagery for Geolocation Viewer")
print("    If this station will have NO internet access after setup, you can pre-download a")
print("    small cache of USGS National Map topographic imagery now, while online, so the")
print("    Geolocation Viewer still shows real map backgrounds later (not just placemark pins")
print("    on a blank grid).")
print("    This uses USGS's National Map, which is a US government work in the public domain")
print("    with no restrictions on download - unlike OpenStreetMap's tile server, whose usage")
print("    policy forbids exactly this kind of pre-download. Coverage is the US and its")
print("    territories. Skip if unsure; live online maps are unaffected either way.")
tiles_choice = input("    Download offline map imagery now? [y/N]: ").strip().lower()
if tiles_choice in ('y', 'yes'):
    download_offline_tiles(INSTALL_DIR)
else:
    print("    Skipped - the Geolocation Viewer will show pins on a blank grid if this station is offline later.")

# gunicorn only needs to be reachable from outside this host if nginx isn't
# fronting it; with nginx handling TLS on 80/443, gunicorn should stay on
# loopback only.
GUNICORN_BIND = "127.0.0.1:5000" if USE_TLS else "0.0.0.0:5000"

# 6. Install Systemd Service Unit
print("\n[*] Installing systemd WSGI production service...")
service_path = "/etc/systemd/system/pi-forensics.service"

# FORENSIC_USER is harmless to leave here (not a secret - see runtime_config.json's
# hashed 'users' list, the actual credential store once seeding above succeeds).
# FORENSIC_PASS is only written here as a fallback for the rare case the admin
# account above failed to seed (see admin_seeded) - once real accounts exist,
# baking a second, plaintext copy of the same password into this file would be
# pure redundant risk with no benefit, so it's deliberately omitted.
env_lines = f'Environment="FORENSIC_USER={FORENSIC_USER}"'
if not admin_seeded:
    env_lines += f'\nEnvironment="FORENSIC_PASS={FORENSIC_PASS}"'

service_content = f"""[Unit]
Description=Pi Forensics Suite (Production WSGI)
After=network.target network-online.target

[Service]
Type=simple
User={SERVICE_USER}
Group={SERVICE_USER}
WorkingDirectory={INSTALL_DIR}

# Set interactively above. If you need to change these later, either edit
# this file directly or use the Settings tab in the dashboard (which manages
# runtime_config.json's real account store, not these env vars, once at
# least one user exists there).
{env_lines}

# Restricts the file-explorer/report/attachment/imaging-destination API
# to this directory tree. Defaults to /mnt if unset.
Environment="FORENSIC_ROOT=/mnt"

# Skips login for the physical kiosk touchscreen only - remote/LAN/WiFi
# access always still requires authentication regardless of this setting.
# Defaults to bypassing (this line is informational; app.py's default is
# already "on" even without it). Uncomment to require login locally too:
# Environment="FORENSIC_KIOSK_AUTH_BYPASS=0"

# Bind address depends on whether nginx+TLS was set up above:
#   - With TLS: gunicorn stays on loopback (127.0.0.1) and nginx is the
#     only thing listening on the network, terminating TLS on 80/443.
#   - Without TLS: gunicorn binds 0.0.0.0 directly so the documented
#     "Remote Web Interface" (LAN access to http://<PI_IP_ADDRESS>:5000)
#     still works. Every request still requires HTTP Basic Auth (see
#     app.py) regardless of which mode is active - just note that without
#     TLS, those credentials go out in the clear.
# Single worker process is required here: current_job/job_lock live in
# Python process memory, not a shared store (Redis, DB, etc.), so multiple
# gunicorn *worker processes* would each get their own independent copy -
# a progress-poll request routed to a different worker than the one
# running the acquisition would show stale/default state. --threads
# still lets gunicorn handle concurrent requests (e.g. polling progress
# while a job runs) within that single process, where the shared state
# actually is shared.
# --threads bumped 4 -> 8 (2026-08-28, first real Android device test): a
# single Auto Analyze detect() call issued moments after an 8.7GB/1776-file
# adb pull completed onto the same NFS-mounted evidence store transiently
# stalled in the kernel NFS client (nfs_iocounter_wait, waiting for pending
# writeback on the mount to drain - confirmed via /proc/<tid>/wchan, not an
# app-logic bug: every individual filesystem call the route makes measured
# under 20ms once the writeback cleared). With only 4 threads total, that
# one stalled request consumed the whole pool and made the ENTIRE app
# unresponsive to every other request (confirmed live: even /api/whoami
# stopped responding) for as long as the stall lasted - a real severity
# issue for an appliance meant to stay usable mid-examination, even though
# the underlying NFS stall itself was a rare, transient timing collision.
# 8 threads (~2x a typical Pi's core count, a standard ratio for an
# I/O-bound threaded worker) doesn't fix a slow filesystem call, but keeps
# one stalled request from starving every other concurrent request (the
# browser's own telemetry polling alone can have 2-4 requests in flight at
# idle) - a cheap, safe mitigation since threads share the same process
# memory, so job_lock/current_job stay correctly shared exactly as before.
ExecStart={INSTALL_DIR}/venv/bin/python3 -m gunicorn --workers 1 --worker-class gthread --threads 8 --timeout 300 --bind {GUNICORN_BIND} app:app
Restart=always
RestartSec=3

[Install]
WantedBy=multi-user.target
"""
with open(service_path, "w") as f:
    f.write(service_content)
# Restricted to root regardless of whether admin_seeded ended up True (no
# plaintext password written above) or False (the FORENSIC_PASS fallback
# line is present) - matching every other secret this installer writes
# (sudoers file, TLS key).
os.chmod(service_path, 0o600)

subprocess.run(["systemctl", "daemon-reload"], check=True)
subprocess.run(["systemctl", "enable", "pi-forensics.service"], check=True)
# Always restart (not just "enable --now"): if this is a re-run of the
# installer and the service was already active, --now would leave the OLD
# process (with the OLD FORENSIC_USER/FORENSIC_PASS still in memory)
# running, even though the unit file on disk now has new credentials.
# restart works correctly whether the service was stopped or running.
subprocess.run(["systemctl", "restart", "pi-forensics.service"], check=True)

# 7. Configure Touchscreen Kiosk Autostart (Labwc)
print(f"\n[*] Configuring Wayland kiosk autostart for '{SERVICE_USER}' in {USER_HOME}...")
kiosk_dir = os.path.join(USER_HOME, ".config", "labwc")
os.makedirs(kiosk_dir, exist_ok=True)
autostart_path = os.path.join(kiosk_dir, "autostart")

autostart_content = f"""#!/bin/bash
export DISPLAY=:0
export WAYLAND_DISPLAY=wayland-0
export XDG_RUNTIME_DIR=/run/user/$(id -u)

wlr-randr --output ALL --on 2>/dev/null || true

# Give the display a moment to finish resolution negotiation before
# chromium launches. There's a known bug (github.com/RPi-Distro/chromium
# issue #54) where Chromium in kiosk mode on labwc/Wayland can drop out of
# proper fullscreen if the display's mode changes/settles after Chromium
# has already started - it doesn't crash, it just ends up in a broken
# fullscreen-transition state that can look like a blank/white screen even
# though the process is running fine. This delay reduces the chance of
# racing that.
sleep 3

# On-screen keyboard for touch input.
#
# Previously disabled after wvkbd-mobintl was observed crash-looping on at
# least one real deployment (rapid restart cycle every ~3s, each cycle's
# layer-shell surface mapping/unmapping briefly, which looked like the whole
# kiosk screen flashing between the keyboard and the app). Re-enabled after
# live debugging directly against a real deployed station's already-running
# kiosk session (SSH'd in, launched wvkbd-mobintl against the live Wayland
# socket with logging, then stress-tested it with 7 rapid SIGUSR2/SIGUSR1
# show/hide toggles 0.3s apart - the exact layer-shell mapping/unmapping
# the original bug describes) and found it completely stable: no crash, no
# restart, same PID throughout, chromium unaffected. Output still stays
# redirected to a log, and the respawn loop stays capped (not unconditional)
# in case a real cold-boot startup race - not reproducible by attaching to
# an already-running session - still triggers something that live test
# against a warm session couldn't catch.
wvkbd_restarts=0
while [ "$wvkbd_restarts" -lt 10 ]; do
    wvkbd-mobintl --hidden -H 340 -L 230 >> /tmp/wvkbd.log 2>&1
    wvkbd_restarts=$((wvkbd_restarts + 1))
    echo "[kiosk] wvkbd exited (restart $wvkbd_restarts/10), retrying in 3s..." >&2
    sleep 3
done &

# Respawn loop: if chromium crashes or is closed, relaunch it rather than
# leaving a blank screen until the next reboot. This is the equivalent of
# the old pi-kiosk.service's "Restart=on-failure", implemented here instead
# since that unit depended on an X11 session (DISPLAY/XAUTHORITY) this
# Wayland/labwc setup doesn't use. The 3s sleep between attempts avoids a
# tight crash loop if something (e.g. a GPU driver issue) makes chromium
# fail immediately every time.
while true; do
    # Settings > Service Controls & Diagnostics > "Touchscreen Kiosk Mode"
    # (routes/settings.py's set_kiosk_mode()) creates/removes this exact
    # marker file - never touches this script itself, see restart_touch_
    # kiosk()'s own comment for why a route must never re-launch the whole
    # autostart script (a real, previously-shipped bug: two independent
    # respawn loops racing each other, killing/relaunching chromium
    # against one another forever, which looked like a rapid white-flash
    # flicker on the touchscreen). Checked once per loop iteration (every
    # 3s) so a live toggle takes effect quickly without needing a reboot.
    if [ -f "{INSTALL_DIR}/.kiosk_disabled" ]; then
        sleep 3
        continue
    fi

    # Clean up any stale lock/singleton files a crashed chromium left behind
    # - without this, a respawn after a crash can fail to start at all.
    killall -9 chromium chromium-browser 2>/dev/null || true
    rm -rf {USER_HOME}/.config/chromium/Singleton*
    rm -rf {USER_HOME}/.config/chromium/Default/LOCK*
    rm -rf {USER_HOME}/.config/chromium/Default/Preferences.lock

    # Re-check the backend is actually up before each (re)launch - avoids
    # respawning against a dead service if pi-forensics.service is restarting.
    for i in {{1..30}}; do
        if curl -s -I http://127.0.0.1:5000 | grep -q "200 OK"; then
            break
        fi
        sleep 1
    done

    chromium \\
      --kiosk \\
      --ozone-platform=wayland \\
      --enable-features=UseOzonePlatform \\
      --password-store=basic \\
      --use-mock-keychain \\
      --no-default-browser-check \\
      --no-first-run \\
      --gpu-subsystem-startup-dialog=0 \\
      --ignore-gpu-blocklist \\
      --noerrdialogs \\
      --disable-infobars \\
      --disable-session-crashed-bubble \\
      --disable-component-update \\
      --check-for-update-interval=31536000 \\
      http://127.0.0.1:5000

    echo "[kiosk] chromium exited, restarting in 3s..." >&2
    sleep 3
done &

# Periodic watchdog: restart chromium every 30 minutes even if it's still
# technically running. This exists specifically for the labwc/Chromium
# fullscreen bug mentioned above - that failure mode leaves chromium running
# but visually stuck, which the crash-recovery loop above can't catch on its
# own since it only reacts to chromium actually exiting. The crash-recovery
# loop picks the kill up and relaunches fresh within a few seconds.
#
# Only when the touchscreen is idle (2026-11-20): it used to fire on the
# clock, mid-sentence, and Reporting text typed since the last save was gone.
# The page touches {INSTALL_DIR}/.kiosk_last_input on real input (once a
# minute at most - see /api/kiosk/activity); once the restart is due, it waits
# until that file is 10+ minutes old, re-checking every 5 minutes. A frozen
# page can't report input, so a genuinely stuck screen is still restarted.
# Typed Reporting text is also autosaved in the browser and restored after.
while true; do
    sleep 1800
    while true; do
        last_input=$(stat -c %Y "{INSTALL_DIR}/.kiosk_last_input" 2>/dev/null || echo 0)
        if [ $(( $(date +%s) - last_input )) -ge 600 ]; then
            break
        fi
        sleep 300
    done
    pkill -9 -f "chromium.*--kiosk" 2>/dev/null || true
done &
"""
with open(autostart_path, "w") as f:
    f.write(autostart_content)
os.chmod(autostart_path, 0o755)

# 7a. Disable PCManFM's Autorun/Automount Prompts
# The labwc autostart above launches chromium in kiosk mode ON TOP OF the
# stock Raspberry Pi OS desktop session, not instead of it - pcmanfm --desktop
# (the panel/desktop-icon manager) is still part of the normal boot sequence
# underneath. That stock session ships PCManFM's autorun feature enabled by
# default, which pops PCManFM's own "what would you like to do with this
# drive?" dialog whenever removable media is inserted - confirmed live,
# completely independent of and invisible to this app. That's a real
# forensic-soundness gap, not just visual clutter: clicking through it
# browses evidence media via PCManFM, outside this app's audit-logged
# workflow entirely, and its automount can race the udev write-block rule
# at the moment of insertion. Disabling all three of PCManFM's own
# mount/autorun switches means nothing happens at the OS level on insert -
# the only way to interact with a drive stays File Explorer/Acquisition
# inside the app itself.
print(f"\n[*] Disabling PCManFM autorun/automount prompts for '{SERVICE_USER}'...")
pcmanfm_dir = os.path.join(USER_HOME, ".config", "pcmanfm", "default")
os.makedirs(pcmanfm_dir, exist_ok=True)
pcmanfm_conf_path = os.path.join(pcmanfm_dir, "pcmanfm.conf")
PCMANFM_VOLUME_KEYS = ("mount_on_startup", "mount_removable", "autorun")

pcmanfm_conf_text = ""
if os.path.exists(pcmanfm_conf_path):
    with open(pcmanfm_conf_path) as f:
        pcmanfm_conf_text = f.read()

if "[volume]" in pcmanfm_conf_text:
    for key in PCMANFM_VOLUME_KEYS:
        if re.search(rf"^{key}=.*$", pcmanfm_conf_text, re.MULTILINE):
            pcmanfm_conf_text = re.sub(rf"^{key}=.*$", f"{key}=0", pcmanfm_conf_text, flags=re.MULTILINE)
        else:
            pcmanfm_conf_text = pcmanfm_conf_text.replace("[volume]", f"[volume]\n{key}=0", 1)
else:
    pcmanfm_conf_text += "\n[volume]\n" + "\n".join(f"{key}=0" for key in PCMANFM_VOLUME_KEYS) + "\n"

with open(pcmanfm_conf_path, "w") as f:
    f.write(pcmanfm_conf_text)

# Verify rather than trust the write - read back what's actually on disk,
# matching this file's established discipline for anything that silently
# fails in a way that would leave the station worse off than assumed (see
# the autologin verification right below).
with open(pcmanfm_conf_path) as f:
    pcmanfm_verify_text = f.read()
pcmanfm_ok = all(re.search(rf"^{key}=0\s*$", pcmanfm_verify_text, re.MULTILINE) for key in PCMANFM_VOLUME_KEYS)
if pcmanfm_ok:
    print("[+] PCManFM autorun/automount disabled and verified.")
else:
    print(f"[!] Could not confirm PCManFM autorun settings were disabled - check {pcmanfm_conf_path} manually.")

subprocess.run(["chown", "-R", f"{SERVICE_USER}:{SERVICE_USER}", os.path.join(USER_HOME, ".config")], check=True)

# 7b. Disable GVFS/udisks2 Automount at the dconf Level (Separate from PCManFM)
# PCManFM's own [volume] autorun/mount switches (above) only control PCManFM's
# reaction to a newly-inserted drive - they do NOT control gvfs-udisks2-volume-
# monitor, a separate background daemon that automounts (and auto-opens a file
# browser on) removable media based on the org.gnome.desktop.media-handling
# gsettings schema. Confirmed live: even with PCManFM's autorun fully disabled,
# this schema's automount/automount-open keys still default to true, so gvfs
# would keep silently auto-mounting evidence media - a second, independent
# path to exactly the same forensic-soundness problem the PCManFM fix above
# addresses, just without even the courtesy of a prompt. Fixed the same way
# any sysadmin permanently overrides a GNOME setting system-wide: a dconf
# database override (not a per-user gsettings call, which only works against
# an already-running session and wouldn't survive re-provisioning), locked so
# it can't be silently re-enabled by any future per-user override. Verified
# live to take effect immediately via `dconf update` with no reboot required
# (unlike the ini-file-based PCManFM fix above, which needs PCManFM to restart
# to reread it).
print("\n[*] Disabling GVFS/udisks2 automount (dconf) globally...")
dconf_locks_dir = "/etc/dconf/db/local.d/locks"
os.makedirs(dconf_locks_dir, exist_ok=True)
dconf_override_path = "/etc/dconf/db/local.d/00_media-handling"
dconf_lock_path = os.path.join(dconf_locks_dir, "media-handling")

with open(dconf_override_path, "w") as f:
    f.write(
        "[org/gnome/desktop/media-handling]\n"
        "automount=false\n"
        "automount-open=false\n"
        "autorun-never=true\n"
    )
with open(dconf_lock_path, "w") as f:
    f.write(
        "/org/gnome/desktop/media-handling/automount\n"
        "/org/gnome/desktop/media-handling/automount-open\n"
        "/org/gnome/desktop/media-handling/autorun-never\n"
    )
subprocess.run(["dconf", "update"], check=True)

# Verify rather than trust dconf update's exit code - read back what a real
# client session would actually see, same discipline as the PCManFM check
# above and the autologin check below.
dconf_verify = subprocess.run(
    ["dconf", "read", "/org/gnome/desktop/media-handling/automount"],
    capture_output=True, text=True
)
if dconf_verify.stdout.strip() == "false":
    print("[+] GVFS/udisks2 automount disabled and verified.")
else:
    print("[!] Could not confirm GVFS/udisks2 automount was disabled - check /etc/dconf/db/local.d/ manually.")

# 7b. Enable Desktop Autologin for SERVICE_USER
# labwc only runs ~/.config/labwc/autostart when SERVICE_USER's graphical
# desktop session actually starts. On a stock image that requires desktop
# autologin to be explicitly enabled - without it, the Pi boots to a login
# prompt, no desktop session ever starts, and kiosk mode never launches,
# even though everything above was configured correctly.
print(f"\n[*] Enabling desktop autologin for '{SERVICE_USER}'...")
AUTOLOGIN_OK = False
raspi_config_check = subprocess.run(["which", "raspi-config"], capture_output=True, text=True)

if raspi_config_check.returncode == 0:
    # do_boot_behaviour B4 reads $USER from ITS OWN process environment to
    # decide who to autologin (it literally does `autologin-user=$USER`
    # internally) - since this installer runs as root, $USER would resolve
    # to "root" unless we override it here. Getting this wrong silently
    # autologins the wrong account.
    autologin_env = dict(os.environ)
    autologin_env["USER"] = SERVICE_USER
    autologin_res = subprocess.run(
        ["raspi-config", "nonint", "do_boot_behaviour", "B4"],
        capture_output=True, text=True, env=autologin_env
    )
    # Verify rather than trust the exit code - read back what was actually written.
    lightdm_conf = "/etc/lightdm/lightdm.conf"
    if autologin_res.returncode == 0 and os.path.exists(lightdm_conf):
        with open(lightdm_conf) as f:
            conf_text = f.read()
        if re.search(rf"^autologin-user={re.escape(SERVICE_USER)}\s*$", conf_text, re.MULTILINE):
            AUTOLOGIN_OK = True
            print(f"[+] Desktop autologin enabled and verified for '{SERVICE_USER}'.")

    if not AUTOLOGIN_OK:
        print(f"[!] Could not confirm autologin was set correctly for '{SERVICE_USER}'.")
        if autologin_res.stderr.strip():
            print(f"    raspi-config said: {autologin_res.stderr.strip()}")
else:
    print("[!] raspi-config not found (not Raspberry Pi OS, or a Lite/headless image).")

if not AUTOLOGIN_OK:
    print(f"    Kiosk mode will NOT start on boot until this is fixed. Set it manually:")
    print(f"      sudo raspi-config  ->  1 System Options  ->  S5 Boot / Auto Login  ->  B4 Desktop Autologin")
    print(f"    Make sure '{SERVICE_USER}' is the account selected, then reboot.")

print("\n====================================================")
print("   [+] INSTALLATION COMPLETE!                       ")
print(f"   Service running under account: '{SERVICE_USER}'")
print(f"   Dashboard login username: '{FORENSIC_USER}'")
if USE_TLS:
    print("   The Forensic Station is running at https://127.0.0.1 (self-signed cert)")
    print(f"   ...and on your LAN at https://<this Pi's IP address>")
    print("   gunicorn itself is only reachable on loopback - nginx handles TLS.")
else:
    print("   The Forensic Station is running at http://127.0.0.1:5000")
    print(f"   ...and on your LAN at http://<this Pi's IP address>:5000")
    print("   NOTE: this is plain HTTP - credentials are not encrypted in transit.")
if AUTOLOGIN_OK:
    print("   Reboot your Pi to launch into touch kiosk mode.  ")
else:
    print("   Kiosk mode will NOT start on reboot yet - see below.")
print("====================================================")

remaining_steps = []
if not AUTOLOGIN_OK:
    remaining_steps.append(
        f"Fix desktop autologin for kiosk mode (see [!] messages above) - "
        f"sudo raspi-config -> System Options -> Boot / Auto Login -> Desktop Autologin, "
        f"account '{SERVICE_USER}'."
    )
def _default_password_in_use():
    """True only when the dashboard login really is 'forensics': for an
    existing account, its stored hash is checked with the venv's werkzeug."""
    if EXISTING_ADMIN_HASH is None:
        return FORENSIC_PASS == "forensics"
    if not EXISTING_ADMIN_HASH:
        return False
    res = subprocess.run(
        [venv_python, "-c",
         "from werkzeug.security import check_password_hash; import sys; "
         "print(check_password_hash(sys.argv[1], 'forensics'))", EXISTING_ADMIN_HASH],
        capture_output=True, text=True)
    return res.returncode == 0 and res.stdout.strip() == "True"


if _default_password_in_use():
    remaining_steps.append(
        f"Change the dashboard password for '{FORENSIC_USER}' - it's still the default 'forensics'. "
        "Use Settings > User Accounts."
    )
if not USE_TLS:
    remaining_steps.append("Consider re-running this installer to add TLS, or set it up manually.")

if remaining_steps:
    print("\n[ACTION NEEDED]")
    for i, step in enumerate(remaining_steps, 1):
        print(f"  {i}) {step}")
    print("====================================================")

print("\nTo remove this installation later, run: sudo python3 uninstall.py")
print("====================================================")