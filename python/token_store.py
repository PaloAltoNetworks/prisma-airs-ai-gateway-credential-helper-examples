"""
Keeps the sign-in token encrypted on the user's computer, never as plain text.
Used by browser_sign_in.py and device_sign_in.py; keep it in the same folder.

How the token is protected
  macOS    In the user's login keychain, which macOS encrypts with the user's
           login password. The keychain item is named "aigw-example".
           Note: the item is created by Python, so the keychain lets Python
           read it without asking. A compiled helper, such as the one in
           ../advanced, can limit that to itself.
  Windows  In a file encrypted with DPAPI, the encryption Windows ties to the
           user's login: %LOCALAPPDATA%\\aigw-example\\token.bin
           Only this user, on this computer, can decrypt it.
  Linux    WARNING: Linux has no built-in keychain like macOS and Windows,
           so this needs one of two tools, installed by the user. Without
           them it stops with instructions; it never saves the token as
           plain text.
           - secret-tool: the desktop keyring (GNOME Keyring, KWallet),
             encrypted with the user's login password. Desktop sessions only.
             Install: sudo apt install libsecret-tools
                      (Fedora, RHEL: sudo dnf install libsecret)
           - keyctl: the kernel keyring, for servers used over SSH. The token
             stays in memory and is never written to disk, so it is gone
             after a restart or 3 days unused; the user signs in again.
             Install: sudo apt install keyutils
                      (Fedora, RHEL: sudo dnf install keyutils)
             Most containers block the kernel keyring.
  Others   Not supported.

macOS and Windows: standard library only (ctypes calls the system's own
encryption functions), nothing to install.
"""

import ctypes
import json
import os
import sys

if sys.platform == "darwin":
    # --- macOS: the login keychain -------------------------------------------
    _security = ctypes.CDLL("/System/Library/Frameworks/Security.framework/Security")
    _cf = ctypes.CDLL("/System/Library/Frameworks/CoreFoundation.framework/CoreFoundation")
    _NAME = b"aigw-example"  # keychain item name (service and account)

    def _find():
        """Return (keychain item, saved bytes), or (None, None) if not found."""
        size, data, item = ctypes.c_uint32(), ctypes.c_void_p(), ctypes.c_void_p()
        status = _security.SecKeychainFindGenericPassword(
            None, len(_NAME), _NAME, len(_NAME), _NAME,
            ctypes.byref(size), ctypes.byref(data), ctypes.byref(item))
        if status != 0:
            # Not found, or the keychain is locked (for example over SSH:
            # run "security unlock-keychain" first).
            return None, None
        saved = ctypes.string_at(data, size.value)
        _security.SecKeychainItemFreeContent(None, data)
        return item, saved

    def _read():
        item, saved = _find()
        if item:
            _cf.CFRelease(item)
        return saved

    def _delete():
        item, _ = _find()
        if item:
            _security.SecKeychainItemDelete(item)
            _cf.CFRelease(item)

    def _write(data):
        _delete()  # replace any older token
        status = _security.SecKeychainAddGenericPassword(
            None, len(_NAME), _NAME, len(_NAME), _NAME, len(data), data, None)
        if status != 0:
            raise SystemExit("The keychain did not save the token (error %d)." % status)

elif sys.platform == "win32":
    # --- Windows: a file encrypted with DPAPI ---------------------------------
    from ctypes import wintypes

    _FILE = os.path.join(os.environ["LOCALAPPDATA"], "aigw-example", "token.bin")

    class _Blob(ctypes.Structure):
        _fields_ = [("size", wintypes.DWORD), ("data", ctypes.POINTER(ctypes.c_char))]

    def _dpapi(function, data):
        """Run CryptProtectData (encrypt) or CryptUnprotectData (decrypt)."""
        buffer = ctypes.create_string_buffer(data, len(data))
        blob_in = _Blob(len(data), ctypes.cast(buffer, ctypes.POINTER(ctypes.c_char)))
        blob_out = _Blob()
        never_prompt = 1  # CRYPTPROTECT_UI_FORBIDDEN
        if not function(ctypes.byref(blob_in), None, None, None, None,
                        never_prompt, ctypes.byref(blob_out)):
            raise SystemExit("Windows could not encrypt or decrypt the token.")
        try:
            return ctypes.string_at(blob_out.data, blob_out.size)
        finally:
            ctypes.windll.kernel32.LocalFree(blob_out.data)

    def _read():
        try:
            with open(_FILE, "rb") as f:
                return _dpapi(ctypes.windll.crypt32.CryptUnprotectData, f.read())
        except FileNotFoundError:
            return None

    def _delete():
        try:
            os.remove(_FILE)
        except FileNotFoundError:
            pass

    def _write(data):
        encrypted = _dpapi(ctypes.windll.crypt32.CryptProtectData, data)
        os.makedirs(os.path.dirname(_FILE), exist_ok=True)
        with open(_FILE, "wb") as f:
            f.write(encrypted)

elif sys.platform.startswith("linux"):
    # --- Linux: the desktop keyring, or the kernel keyring ---------------------
    import shutil
    import subprocess

    _NAME = "aigw-example"
    _HELP = (
        "Linux has no built-in keychain like macOS and Windows, so this example needs\n"
        "one of these tools to keep the token safe. It never saves the token as plain text.\n"
        "  On a desktop:  sudo apt install libsecret-tools   (Fedora, RHEL: sudo dnf install libsecret)\n"
        "  On a server:   sudo apt install keyutils          (Fedora, RHEL: sudo dnf install keyutils)\n"
        "Most containers block the kernel keyring that keyutils uses.")

    if not (shutil.which("secret-tool") or shutil.which("keyctl")):
        raise SystemExit("Neither secret-tool nor keyctl is installed.\n" + _HELP)

    def _run(*command, data=None):
        """Run a tool. Return its output, or None if it is missing or failed."""
        if not shutil.which(command[0]):
            return None
        try:
            # The token goes through stdin, never on the command line, where
            # other users could see it in the process list.
            result = subprocess.run(command, input=data, capture_output=True, timeout=20)
        except subprocess.TimeoutExpired:
            return None
        return result.stdout if result.returncode == 0 else None

    def _kernel_key():
        """Return (keyring, key) IDs for the saved token; key is None if absent."""
        # The user's persistent kernel keyring, linked into this session.
        ring = _run("keyctl", "get_persistent", "@s")
        if not ring:
            return None, None
        ring = ring.decode().strip()
        key = _run("keyctl", "search", ring, "user", _NAME)
        return ring, key.decode().strip() if key else None

    def _read():
        saved = _run("secret-tool", "lookup", "service", _NAME)
        if saved:
            return saved
        _, key = _kernel_key()
        return _run("keyctl", "pipe", key) if key else None

    def _delete():
        _run("secret-tool", "clear", "service", _NAME)
        ring, key = _kernel_key()
        if key:
            _run("keyctl", "unlink", key, ring)

    def _write(data):
        _delete()  # replace any older token
        if _run("secret-tool", "store", "--label", "aigw-example sign-in token",
                "service", _NAME, data=data) is not None:
            return  # saved in the desktop keyring
        ring, _ = _kernel_key()
        if ring and _run("keyctl", "padd", "user", _NAME, ring, data=data) is not None:
            return  # saved in the kernel keyring
        if shutil.which("keyctl"):
            raise SystemExit("Could not save the token: the kernel keyring is blocked here, as in most\n"
                             "containers, and there is no desktop keyring. The token was not saved.")
        raise SystemExit("Could not save the token: there is no desktop keyring here (for example over\n"
                         "SSH). The token was not saved.\n" + _HELP)

else:
    raise SystemExit("This example supports macOS, Windows and Linux only.")


# --- what the sign-in scripts call -------------------------------------------

def save(token):
    """Encrypt and save the token (a dict)."""
    _write(json.dumps(token).encode())


def load():
    """Return the saved token (a dict), or None if there is none."""
    data = _read()
    try:
        return json.loads(data) if data else None
    except ValueError:
        return None


def delete():
    """Delete the saved token."""
    _delete()
