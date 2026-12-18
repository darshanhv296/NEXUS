"""Dedicated interactive verification harness for NEXUS (V1.1).

Run this script in an unlocked interactive Windows session:
    .\.venv\Scripts\python.exe scripts\interactive_verify.py

It creates a dedicated NEXUS test window, asks for explicit user approval
before injecting any input, enforces foreground-window focus checks (expected_hwnd),
and reports PASS/FAIL results for mouse, keyboard, emergency stop, and app detection.
"""

from __future__ import annotations

import ctypes
import sys
import threading
import time
import tkinter as tk
import uuid
from pathlib import Path
from typing import Any

ROOT_DIR = Path(__file__).resolve().parent.parent
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

from agent import Remote296Agent  # noqa: E402
from config import AgentConfig  # noqa: E402


GA_ROOT = 2


def _req(agent: Remote296Agent, operation: str, payload: dict[str, Any] | None = None) -> dict[str, Any]:
    return agent.adapter.handle_request(
        {
            "request_id": f"iverify-{uuid.uuid4().hex[:10]}",
            "operation": operation,
            "payload": payload or {},
        }
    ).to_dict()


def main() -> int:
    print("=== NEXUS — Interactive Input & App Verification (V1.1) ===")
    print("This will open a dedicated NEXUS test window.")
    answer = input("Approve running interactive mouse/keyboard tests in the dedicated window? [y/N]: ").strip().lower()
    if answer != "y":
        print("Aborted by user.")
        return 0

    cfg = AgentConfig.from_env()
    agent = Remote296Agent(config=cfg, debug=True)
    agent.start(install_signal_handlers=False)

    events: dict[str, int] = {
        "motion": 0,
        "left_click": 0,
        "right_click": 0,
        "double_click": 0,
        "scroll": 0,
        "drag_release": 0,
    }
    results: list[tuple[str, str, str]] = []

    root = tk.Tk()
    root.title("NEXUS — Interactive Input Test Window")
    root.geometry("640x480+150+150")
    root.attributes("-topmost", True)

    canvas = tk.Canvas(root, width=600, height=220, bg="#f4f6f8", highlightthickness=1, highlightbackground="#888")
    canvas.pack(padx=16, pady=(12, 8))
    canvas.create_text(300, 110, text="NEXUS Mouse Test Area", fill="#333", font=("Segoe UI", 12))

    text_box = tk.Text(root, width=70, height=6, font=("Consolas", 10))
    text_box.pack(padx=16, pady=6)

    def _on_emergency() -> None:
        _req(agent, "security.emergency_stop")

    stop_btn = tk.Button(root, text="EMERGENCY STOP", bg="#c62828", fg="white", command=_on_emergency)
    stop_btn.pack(pady=6)

    canvas.bind("<Motion>", lambda _e: events.__setitem__("motion", events["motion"] + 1))
    canvas.bind("<Button-1>", lambda _e: events.__setitem__("left_click", events["left_click"] + 1))
    canvas.bind("<Button-3>", lambda _e: events.__setitem__("right_click", events["right_click"] + 1))
    canvas.bind("<Double-Button-1>", lambda _e: events.__setitem__("double_click", events["double_click"] + 1))
    canvas.bind("<ButtonRelease-1>", lambda _e: events.__setitem__("drag_release", events["drag_release"] + 1))
    canvas.bind("<MouseWheel>", lambda _e: events.__setitem__("scroll", events["scroll"] + 1))

    def run_tests() -> None:
        try:
            time.sleep(0.6)
            hwnd = int(ctypes.windll.user32.GetAncestor(root.winfo_id(), GA_ROOT))
            _req(agent, "app.focus", {"hwnd": hwnd})
            time.sleep(0.3)

            cx = root.winfo_rootx() + canvas.winfo_x() + 200
            cy = root.winfo_rooty() + canvas.winfo_y() + 100

            # 1. Mouse move
            r_move = _req(agent, "mouse.move", {"x": cx, "y": cy, "expected_hwnd": hwnd})
            time.sleep(0.1)
            results.append(("Mouse movement", "PASS" if r_move["ok"] and events["motion"] > 0 else "FAIL", str(r_move)))

            # 2. Left click
            r_lclick = _req(agent, "mouse.click", {"x": cx, "y": cy, "button": "left", "expected_hwnd": hwnd})
            time.sleep(0.1)
            results.append(("Left click", "PASS" if r_lclick["ok"] and events["left_click"] >= 1 else "FAIL", str(r_lclick)))

            # 3. Right click
            r_rclick = _req(agent, "mouse.click", {"x": cx, "y": cy, "button": "right", "expected_hwnd": hwnd})
            time.sleep(0.1)
            results.append(("Right click", "PASS" if r_rclick["ok"] and events["right_click"] >= 1 else "FAIL", str(r_rclick)))

            # 4. Double click
            r_dclick = _req(agent, "mouse.double_click", {"x": cx, "y": cy, "button": "left", "expected_hwnd": hwnd})
            time.sleep(0.1)
            results.append(("Double click", "PASS" if r_dclick["ok"] and events["double_click"] >= 1 else "FAIL", str(r_dclick)))

            # 5. Scroll
            r_scroll = _req(agent, "mouse.scroll", {"delta_y": -2, "delta_x": 0, "expected_hwnd": hwnd})
            time.sleep(0.1)
            results.append(("Scrolling", "PASS" if r_scroll["ok"] and events["scroll"] >= 1 else "FAIL", str(r_scroll)))

            # 6. Drag
            r_drag = _req(
                agent,
                "mouse.drag",
                {"start_x": cx, "start_y": cy, "end_x": cx + 60, "end_y": cy + 20, "expected_hwnd": hwnd},
            )
            time.sleep(0.1)
            results.append(("Drag and drop", "PASS" if r_drag["ok"] and events["drag_release"] >= 1 else "FAIL", str(r_drag)))

            # 7. Focus text box & Unicode text
            tx = root.winfo_rootx() + text_box.winfo_x() + 40
            ty = root.winfo_rooty() + text_box.winfo_y() + 20
            _req(agent, "mouse.click", {"x": tx, "y": ty, "button": "left", "expected_hwnd": hwnd})
            time.sleep(0.1)
            r_type = _req(agent, "keyboard.type", {"text": "NEXUS ✓", "expected_hwnd": hwnd})
            time.sleep(0.1)
            typed_content = text_box.get("1.0", "end-1c")
            results.append(("Unicode text", "PASS" if r_type["ok"] and "NEXUS" in typed_content else "FAIL", typed_content))

            # 8. Shortcuts: Ctrl+A, Ctrl+C, Right, Ctrl+V
            r_sc1 = _req(agent, "keyboard.shortcut", {"keys": ["ctrl", "a"], "expected_hwnd": hwnd})
            r_sc2 = _req(agent, "keyboard.shortcut", {"keys": ["ctrl", "c"], "expected_hwnd": hwnd})
            _req(agent, "keyboard.press", {"key": "right", "expected_hwnd": hwnd})
            r_sc3 = _req(agent, "keyboard.shortcut", {"keys": ["ctrl", "v"], "expected_hwnd": hwnd})
            time.sleep(0.1)
            sc_ok = r_sc1["ok"] and r_sc2["ok"] and r_sc3["ok"]
            results.append(("Keyboard shortcuts", "PASS" if sc_ok else "FAIL", text_box.get("1.0", "end-1c")))

            # 9. Emergency stop blocks input
            _req(agent, "security.emergency_stop")
            r_blocked = _req(agent, "keyboard.type", {"text": "SHOULD_NOT_TYPE", "expected_hwnd": hwnd})
            results.append(("Emergency stop", "PASS" if not r_blocked["ok"] else "FAIL", str(r_blocked["error"])))

            # 10. VS Code & Browser detection
            vsc = _req(agent, "app.vscode_status")
            brw = _req(agent, "app.browser_status")
            results.append(("VS Code detection", "PASS" if vsc["ok"] else "FAIL", str(vsc["data"])))
            results.append(("Browser detection", "PASS" if brw["ok"] else "FAIL", str(brw["data"])))
        finally:
            root.after(200, root.destroy)

    threading.Thread(target=run_tests, daemon=True).start()
    root.mainloop()
    agent.stop(reason="interactive_verify_complete")

    print("\n=== INTERACTIVE VERIFICATION SUMMARY ===")
    for feat, status, detail in results:
        print(f"- {feat}: {status} | {detail}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
