import base64
import ctypes
import json
import os
import threading
import tkinter as tk
from ctypes import wintypes
from pathlib import Path
from tkinter import messagebox, ttk
from urllib import error, request


CRYPTPROTECT_UI_FORBIDDEN = 0x01


class DATA_BLOB(ctypes.Structure):
    _fields_ = [
        ("cbData", wintypes.DWORD),
        ("pbData", ctypes.POINTER(ctypes.c_byte)),
    ]


crypt32 = ctypes.windll.crypt32
kernel32 = ctypes.windll.kernel32

crypt32.CryptProtectData.argtypes = [
    ctypes.POINTER(DATA_BLOB),
    wintypes.LPCWSTR,
    ctypes.POINTER(DATA_BLOB),
    ctypes.c_void_p,
    ctypes.c_void_p,
    wintypes.DWORD,
    ctypes.POINTER(DATA_BLOB),
]
crypt32.CryptProtectData.restype = wintypes.BOOL

crypt32.CryptUnprotectData.argtypes = [
    ctypes.POINTER(DATA_BLOB),
    ctypes.POINTER(wintypes.LPWSTR),
    ctypes.POINTER(DATA_BLOB),
    ctypes.c_void_p,
    ctypes.c_void_p,
    wintypes.DWORD,
    ctypes.POINTER(DATA_BLOB),
]
crypt32.CryptUnprotectData.restype = wintypes.BOOL

kernel32.LocalFree.argtypes = [wintypes.HLOCAL]
kernel32.LocalFree.restype = wintypes.HLOCAL


def _bytes_to_blob(raw_bytes: bytes) -> tuple[DATA_BLOB, ctypes.Array]:
    buffer = ctypes.create_string_buffer(raw_bytes)
    blob = DATA_BLOB(len(raw_bytes), ctypes.cast(buffer, ctypes.POINTER(ctypes.c_byte)))
    return blob, buffer


def _blob_to_bytes(blob: DATA_BLOB) -> bytes:
    return ctypes.string_at(blob.pbData, blob.cbData)


def protect_bytes(raw_bytes: bytes) -> bytes:
    input_blob, input_buffer = _bytes_to_blob(raw_bytes)
    output_blob = DATA_BLOB()
    entropy_text = b"TestMemoryLLM:OpenAIKey"
    entropy_blob, entropy_buffer = _bytes_to_blob(entropy_text)

    success = crypt32.CryptProtectData(
        ctypes.byref(input_blob),
        "OpenAI API Key",
        ctypes.byref(entropy_blob),
        None,
        None,
        CRYPTPROTECT_UI_FORBIDDEN,
        ctypes.byref(output_blob),
    )
    if not success:
        raise ctypes.WinError()

    try:
        return _blob_to_bytes(output_blob)
    finally:
        kernel32.LocalFree(output_blob.pbData)
        del input_buffer
        del entropy_buffer


def unprotect_bytes(encrypted_bytes: bytes) -> bytes:
    input_blob, input_buffer = _bytes_to_blob(encrypted_bytes)
    output_blob = DATA_BLOB()
    entropy_text = b"TestMemoryLLM:OpenAIKey"
    entropy_blob, entropy_buffer = _bytes_to_blob(entropy_text)
    description = wintypes.LPWSTR()

    success = crypt32.CryptUnprotectData(
        ctypes.byref(input_blob),
        ctypes.byref(description),
        ctypes.byref(entropy_blob),
        None,
        None,
        CRYPTPROTECT_UI_FORBIDDEN,
        ctypes.byref(output_blob),
    )
    if not success:
        raise ctypes.WinError()

    try:
        return _blob_to_bytes(output_blob)
    finally:
        if description:
            kernel32.LocalFree(description)
        kernel32.LocalFree(output_blob.pbData)
        del input_buffer
        del entropy_buffer


def get_storage_path() -> Path:
    base_dir = Path(os.environ.get("LOCALAPPDATA", Path.home()))
    target_dir = base_dir / "TestMemoryLLM"
    target_dir.mkdir(parents=True, exist_ok=True)
    return target_dir / "openai_key.json"


def save_api_key(api_key: str) -> Path:
    encrypted = protect_bytes(api_key.encode("utf-8"))
    payload = {
        "version": 1,
        "key": base64.b64encode(encrypted).decode("ascii"),
    }
    storage_path = get_storage_path()
    storage_path.write_text(json.dumps(payload, indent=2), encoding="utf-8")
    return storage_path


def load_api_key() -> str:
    storage_path = get_storage_path()
    if not storage_path.exists():
        raise FileNotFoundError("No saved API key was found.")

    payload = json.loads(storage_path.read_text(encoding="utf-8"))
    encrypted = base64.b64decode(payload["key"])
    return unprotect_bytes(encrypted).decode("utf-8")


def delete_api_key() -> None:
    storage_path = get_storage_path()
    if storage_path.exists():
        storage_path.unlink()


def test_openai_key(api_key: str) -> str:
    req = request.Request(
        "https://api.openai.com/v1/models",
        headers={
            "Authorization": f"Bearer {api_key}",
            "User-Agent": "TestMemoryLLM-GUI/1.0",
        },
        method="GET",
    )

    try:
        with request.urlopen(req, timeout=15) as response:
            if response.status == 200:
                return "Connection to the OpenAI API succeeded."
            return f"Unexpected HTTP status: {response.status}"
    except error.HTTPError as exc:
        details = exc.read().decode("utf-8", errors="ignore")
        return f"HTTP error {exc.code}: {details}"
    except Exception as exc:
        return f"Test failed: {exc}"


class OpenAIKeyApp:
    def __init__(self, root: tk.Tk) -> None:
        self.root = root
        self.root.title("OpenAI Key Manager")
        self.root.geometry("700x320")
        self.root.minsize(620, 280)

        self.api_key_var = tk.StringVar()
        self.status_var = tk.StringVar(value="Ready.")
        self.path_var = tk.StringVar(value=str(get_storage_path()))

        self._build_ui()

    def _build_ui(self) -> None:
        container = ttk.Frame(self.root, padding=20)
        container.pack(fill="both", expand=True)

        title = ttk.Label(
            container,
            text="Local OpenAI API Key Storage",
            font=("Segoe UI", 16, "bold"),
        )
        title.pack(anchor="w", pady=(0, 8))

        info = (
            "The key is encrypted with Windows DPAPI and can only be read "
            "by the current Windows user on this machine."
        )
        ttk.Label(container, text=info, wraplength=640, justify="left").pack(anchor="w")

        form = ttk.Frame(container, padding=(0, 16, 0, 12))
        form.pack(fill="x")

        ttk.Label(form, text="OpenAI API Key").grid(row=0, column=0, sticky="w", pady=(0, 6))
        entry = ttk.Entry(form, textvariable=self.api_key_var, show="*", width=72)
        entry.grid(row=1, column=0, sticky="ew", padx=(0, 10))
        entry.focus_set()

        self.show_button = ttk.Button(form, text="Show key", command=lambda: self._toggle_mask(entry))
        self.show_button.grid(row=1, column=1, sticky="ew")
        form.columnconfigure(0, weight=1)

        buttons = ttk.Frame(container)
        buttons.pack(fill="x", pady=(0, 12))

        ttk.Button(buttons, text="Save", command=self.save_key).pack(side="left", padx=(0, 8))
        ttk.Button(buttons, text="Load", command=self.load_key).pack(side="left", padx=(0, 8))
        ttk.Button(buttons, text="Delete", command=self.delete_key).pack(side="left", padx=(0, 8))
        ttk.Button(buttons, text="Test connection", command=self.test_key).pack(side="left")

        storage_frame = ttk.LabelFrame(container, text="Stored file", padding=12)
        storage_frame.pack(fill="x", pady=(0, 12))
        ttk.Label(storage_frame, textvariable=self.path_var, wraplength=620, justify="left").pack(anchor="w")

        status_frame = ttk.LabelFrame(container, text="Status", padding=12)
        status_frame.pack(fill="both", expand=True)
        ttk.Label(status_frame, textvariable=self.status_var, wraplength=620, justify="left").pack(anchor="w")

    def _toggle_mask(self, entry: ttk.Entry) -> None:
        if entry.cget("show") == "*":
            entry.configure(show="")
            self.show_button.configure(text="Hide key")
        else:
            entry.configure(show="*")
            self.show_button.configure(text="Show key")

    def set_status(self, message: str) -> None:
        self.status_var.set(message)

    def save_key(self) -> None:
        api_key = self.api_key_var.get().strip()
        if not api_key:
            messagebox.showerror("Missing key", "Enter an OpenAI API key.")
            return

        try:
            path = save_api_key(api_key)
        except Exception as exc:
            self.set_status(f"Save failed: {exc}")
            return

        self.path_var.set(str(path))
        self.set_status("The key was encrypted and saved to disk.")

    def load_key(self) -> None:
        try:
            api_key = load_api_key()
        except FileNotFoundError as exc:
            self.set_status(str(exc))
            return
        except Exception as exc:
            self.set_status(f"Load failed: {exc}")
            return

        self.api_key_var.set(api_key)
        self.set_status("The key was loaded from the encrypted file.")

    def delete_key(self) -> None:
        try:
            delete_api_key()
        except Exception as exc:
            self.set_status(f"Delete failed: {exc}")
            return

        self.api_key_var.set("")
        self.set_status("The encrypted file was deleted.")

    def test_key(self) -> None:
        api_key = self.api_key_var.get().strip()
        if not api_key:
            messagebox.showerror("Missing key", "Enter or load an OpenAI API key.")
            return

        self.set_status("Testing connection to the OpenAI API...")
        thread = threading.Thread(target=self._test_key_worker, args=(api_key,), daemon=True)
        thread.start()

    def _test_key_worker(self, api_key: str) -> None:
        result = test_openai_key(api_key)
        self.root.after(0, lambda: self.set_status(result))


def main() -> None:
    root = tk.Tk()
    style = ttk.Style()
    if "vista" in style.theme_names():
        style.theme_use("vista")
    app = OpenAIKeyApp(root)
    root.mainloop()


if __name__ == "__main__":
    main()
