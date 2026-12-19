"""Interactive, time-limited AI Web MCP read test on an isolated profile."""

import argparse
import secrets
import tempfile
import time
import tkinter as tk
from pathlib import Path
from tkinter import ttk

from check_web_release import API, local_temp_dir, service

DEFAULT = (
    Path(__file__).resolve().parents[1] / "desktop/src-tauri/build/lab-service/lab-service.exe"
)
PROMPT = (
    "Use the connected app's list_workspaces tool. In its Demo workspace, use read_file "
    "to read hello.txt. Reply with only the verification word inside. Do not guess."
)


def show(request, pair, word, project):
    setup = API + "/clients/" + pair["id"] + "/setup"
    fields = request(setup, "POST")
    fields["prompt"] = PROMPT
    root = tk.Tk()
    root.title("Local AI Bridge · Live AI file test")
    root.configure(bg="#f4f7fa")
    root.attributes("-topmost", True)
    root.after(4000, lambda: root.attributes("-topmost", False))
    panel = tk.Frame(root, bg="white", padx=22, pady=16)
    panel.pack(padx=12, pady=12, fill="both", expand=True)

    def caption(text, size=10, weight="normal", fg="#112940"):
        widget = tk.Label(
            panel,
            text=text,
            font=("Segoe UI", size, weight),
            bg="white",
            fg=fg,
            justify="left",
            wraplength=525,
            anchor="w",
        )
        widget.pack(fill="x", pady=3)
        return widget

    def copy(key):
        root.clipboard_clear()
        root.clipboard_append(fields[key])
        note.configure(text="Copied.")

    def field(key, label, masked=False):
        row = tk.Frame(panel, bg="white")
        row.pack(fill="x", pady=3)
        ttk.Button(row, text="Copy " + label, command=lambda: copy(key), width=22).pack(
            side="right"
        )
        tk.Label(
            row,
            text="••••••••••••" if masked else fields[key],
            bg="#edf7f5",
            fg="#125960",
            font=("Consolas", 9),
            anchor="w",
            padx=6,
            pady=6,
        ).pack(side="left", fill="x", expand=True)

    caption("Can your AI client read this local file?", 16, "bold")
    caption("Read-only · One disposable file · No other folders shared", 10, "bold", "#006d63")
    caption(str(project / "hello.txt"), 9)
    caption(
        "1. In AI Web MCP, remove the expired demo if present. "
        "Add a custom app using these new values under Advanced features."
    )
    field("url", "server URL")
    field("client_id", "Client ID")
    field("client_secret", "Client Secret", True)
    caption(
        "2. Select Next. Enter this one-time code only on the Local AI Bridge page "
        "at the same domain."
    )
    field("pairing_code", "pairing code", True)

    def renew():
        fields.update(request(setup, "POST"))
        copy("pairing_code")

    ttk.Button(panel, text="Get a new code and copy it", command=renew).pack(anchor="e")
    caption("3. In a new AI chat, type @, select your app, paste this prompt and send it.")
    caption(PROMPT, 9)
    ttk.Button(panel, text="Copy test prompt", command=lambda: copy("prompt")).pack(anchor="e")
    state = caption("Waiting for authorization…", 11, "bold", "#006d63")
    caption("4. Paste the AI’s answer here to check it against the file.")
    entry = ttk.Entry(panel)
    entry.pack(fill="x")
    note = caption("This test closes automatically after 20 minutes.", 9)
    start = time.monotonic()
    read = False
    linked = False
    passed = False

    def check():
        nonlocal passed
        if not read:
            note.configure(text="No successful read_file call has reached Local AI Bridge yet.")
        elif word in entry.get().strip().lower():
            passed = True
            state.configure(text="PASS · AI client returned the exact word from the local file.")
            note.configure(
                text="You can end this test now and remove the demo from your AI client."
            )
            print("PASS AI client reply matched the file and the read was audited.", flush=True)
        else:
            note.configure(
                text="The answer did not match. Paste only the word from your AI client."
            )

    def poll():
        nonlocal read, linked
        if time.monotonic() - start > 1200:
            root.destroy()
            return
        if not linked and request("/api/v1/status")["web_mcp"]["linked"]:
            linked = True
            state.configure(text="Linked · Waiting for AI client to read hello.txt")
            print("PASS AI client authorized the disposable client.", flush=True)
        if not read:
            events = request("/api/v1/audit")
            if any(
                e["operation"] == "mcp.read_file"
                and e["outcome"] == "success"
                and e["actor"] == "mcp:" + pair["id"]
                for e in events
            ):
                read = True
                state.configure(text="Read confirmed · Now check the AI’s answer.")
                print(
                    "PASS Local AI Bridge served the only file to the authorized AI client.",
                    flush=True,
                )
        root.after(1600, poll)

    buttons = tk.Frame(panel, bg="white")
    buttons.pack(fill="x")
    ttk.Button(buttons, text="End test", command=root.destroy).pack(side="left")
    ttk.Button(buttons, text="Check answer", command=check).pack(side="right")
    print("Test window ready. Waiting for the AI web read.", flush=True)
    poll()
    root.mainloop()
    return passed


def run(binary, domain):
    with tempfile.TemporaryDirectory(prefix="LAB-file-test-", dir=local_temp_dir()) as folder:
        project = Path(folder) / "Demo"
        project.mkdir()
        word = secrets.token_hex(6)
        (project / "hello.txt").write_text("Verification word = " + word, encoding="utf-8")
        with service(binary, Path(folder) / "state") as request:
            wid = request(
                "/api/v1/workspaces", "POST", {"root": str(project.resolve()), "read_only": True}
            )["id"]
            pair = request(API + "/clients", "POST", {"label": "File test", "workspace_ids": [wid]})
            request(API + "/settings", "PUT", {"domain": domain, "provider": "ngrok"})
            request(API + "/start", "POST")
            try:
                return show(request, pair, word, project)
            finally:
                request(API + "/stop", "POST")
                request("/api/v1/mcp/clients/" + pair["id"], "DELETE")
                print("Closed tunnel and revoked temporary access.", flush=True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--live-ngrok-domain", required=True)
    parser.add_argument("--service", type=Path, default=DEFAULT)
    args = parser.parse_args()
    raise SystemExit(0 if run(args.service, args.live_ngrok_domain) else 1)
