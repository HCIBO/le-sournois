from __future__ import annotations

import subprocess
from dataclasses import dataclass

try:
    import frida
except Exception:
    frida = None

def _android_kind(serial: str) -> str:
    if (serial.startswith(("emulator-", "127.0.0.1:", "localhost:", "192.168.56."))
            or serial.endswith(":5555")):
        return "android-emulator"
    return "android-physical"


@dataclass
class Device:
    id: str
    kind: str
    name: str = ""

    def __str__(self) -> str:
        return f"[{self.kind}] {self.id}" + (f" ({self.name})" if self.name else "")


def list_android() -> list[Device]:
    try:
        out = subprocess.run(["adb", "devices", "-l"], capture_output=True, text=True, timeout=10).stdout
    except Exception:
        return []
    devs = []
    for line in out.splitlines()[1:]:
        line = line.strip()
        if not line or "device" not in line.split()[1:2] and " device" not in line:
            continue
        parts = line.split()
        if len(parts) < 2 or parts[1] != "device":
            continue
        serial = parts[0]
        model = next((p.split(":", 1)[1] for p in parts if p.startswith("model:")), "")
        devs.append(Device(id=serial, kind=_android_kind(serial), name=model))
    return devs


def list_ios() -> list[Device]:
    if frida is None:
        return []
    devs = []
    try:
        for d in frida.enumerate_devices():
            if d.type == "usb":
                if any(a.id == d.id for a in list_android()):
                    continue
                devs.append(Device(id=d.id, kind="ios", name=d.name))
    except Exception:
        pass
    return devs


def list_devices() -> list[Device]:
    return list_android() + list_ios()


def get_frida_device(device_id: str | None = None):
    if frida is None:
        raise RuntimeError("frida not available — pip install frida-tools")
    if device_id:
        return frida.get_device(device_id, timeout=10)
    return frida.get_usb_device(timeout=10)
