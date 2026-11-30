"""Prints the crashed thread of a .NET crash report (DOTNET_EnableCrashReport), as markdown.

    python3 -I build/print-crash-report.py <file>.crashreport.json

The runtime writes the report when a process dies on a signal, such as a SIGSEGV in a native PKCS#11 module.
The crashed thread's stack starts with the runtime's own signal handling (libcoreclr, then the kernel's
signal trampoline in libc). The frame after the trampoline is where the fault happened. Each native frame is
printed with its module and its offset in that module's image, which `addr2line -e <module> <offset>` or
`gdb` turns into a function and line when the module has symbols.
"""

import json
import sys


def describe(frame):
    if frame.get("is_managed") == "true":
        name = frame.get("method_name") or "(managed stub)"
        module = frame.get("filename") or ""
        return f"managed  `{name}`" + (f" in {module}" if module else "")
    module = frame.get("native_module") or "?"
    name = frame.get("unmanaged_name")
    offset = frame.get("native_image_offset", "")
    return f"native   `{module}+{offset}`" + (f" ({name})" if name else "")


def fault_index(frames):
    # The runtime's handler frames are in libcoreclr; the first frame after them that is not, is the signal
    # trampoline, and the one after that faulted. None when the stack does not have that shape.
    seen_runtime = False
    for i, frame in enumerate(frames):
        module = frame.get("native_module") or ""
        if module.startswith("libcoreclr"):
            seen_runtime = True
        elif seen_runtime:
            return i + 1 if i + 1 < len(frames) else None
    return None


def main():
    with open(sys.argv[1], encoding="utf-8") as f:
        payload = json.load(f)["payload"]
    crashed = [t for t in payload.get("threads", []) if t.get("crashed") == "true"]
    print(f"### Test host crash: {payload.get('process_name', '?')}")
    print()
    if not crashed:
        print("The report names no crashed thread.")
        return 0
    frames = crashed[0].get("stack_frames", [])
    start = fault_index(frames)
    if start is None:
        print("The stack does not start with the runtime's signal handler, so all of it follows.")
        start = 0
    else:
        print(f"Faulting frame: {describe(frames[start])}")
    print()
    print(f"Crashed thread {crashed[0].get('native_thread_id', '?')}, from the fault outwards:")
    print()
    print("```")
    for i, frame in enumerate(frames[start:], start):
        print(f"{i:3} {describe(frame)}")
    print("```")
    return 0


if __name__ == "__main__":
    sys.exit(main())
