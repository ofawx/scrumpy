"""Export this Mac's identity to hardware.plist. Runs standalone on Python 3.9."""

from __future__ import annotations

import ctypes
import os
import platform
import plistlib
import subprocess
import sys
from ctypes import c_bool, c_char_p, c_int, c_long, c_ulong, c_void_p
from ctypes import c_uint32 as c_u32

TREE, OPTIONS, POWER = "IODeviceTree:/", "IODeviceTree:/options", "IOPower:/"
NVRAM = "4D1EDE05-38C7-4A6A-9CC6-4BCCA8B38C14"
WANTED = {
    "IOPlatformSerialNumber": (TREE, str),
    "IOPlatformUUID": (TREE, str),
    "product-name": (TREE, bytes),
    "board-id": (TREE, bytes),
    f"{NVRAM}:MLB": (OPTIONS, bytes),
    f"{NVRAM}:ROM": (OPTIONS, bytes),
    # Obfuscated serial, UUIDs, ROM and MLB. Not listed by ioreg.
    "Gq3489ugfi": (POWER, bytes),
    "Fyp98tpgj": (POWER, bytes),
    "kbjfrfpoJU": (POWER, bytes),
    "oycqAZloTNDm": (POWER, bytes),
    "abKPld1EcMni": (POWER, bytes),
}
UTF8 = 0x08000100


class ExportError(Exception):
    pass


def problems(identity) -> list[str]:
    if not isinstance(identity, dict) or not isinstance(identity.get("iokit"), dict):
        return ["it isn't an exported identity"]
    kinds = {name: kind for name, (_, kind) in WANTED.items()} | {"IOMACAddress": bytes}
    values = identity["iokit"] | {"root_disk_uuid": identity.get("root_disk_uuid")}
    return [
        f"{name} is missing"
        for name, kind in {**kinds, "root_disk_uuid": str}.items()
        if not values.get(name) or not isinstance(values[name], kind)
    ]


class IOKit:
    def __init__(self):
        path = "/System/Library/Frameworks/{0}.framework/{0}"
        self.cf = cf = ctypes.CDLL(path.format("CoreFoundation"))
        self.io = io = ctypes.CDLL(path.format("IOKit"))
        for lib, name, result, *args in (
            (cf, "CFStringCreateWithCString", c_void_p, c_void_p, c_char_p, c_u32),
            (cf, "CFStringGetCString", c_bool, c_void_p, c_char_p, c_long, c_u32),
            (cf, "CFGetTypeID", c_ulong, c_void_p),
            (cf, "CFStringGetTypeID", c_ulong),
            (cf, "CFDataGetTypeID", c_ulong),
            (cf, "CFDataGetLength", c_long, c_void_p),
            (cf, "CFDataGetBytePtr", c_void_p, c_void_p),
            (cf, "CFDictionaryCreateMutable", c_void_p, c_void_p, c_long, c_void_p, c_void_p),
            (cf, "CFDictionarySetValue", None, c_void_p, c_void_p, c_void_p),
            (io, "IORegistryEntryFromPath", c_u32, c_u32, c_char_p),
            (
                io,
                "IORegistryEntryCreateCFProperty",
                c_void_p,
                c_u32,
                c_void_p,
                c_void_p,
                c_u32,
            ),
            (io, "IORegistryEntryGetParentEntry", c_int, c_u32, c_char_p, c_void_p),
            (io, "IOServiceMatching", c_void_p, c_char_p),
            (io, "IOServiceGetMatchingService", c_u32, c_u32, c_void_p),
        ):
            fn = getattr(lib, name)
            fn.restype, fn.argtypes = result, args

    def string(self, text: str) -> int:
        return self.cf.CFStringCreateWithCString(None, text.encode(), UTF8)

    def entry(self, path: str) -> int:
        return self.io.IORegistryEntryFromPath(0, path.encode())

    def read(self, entry: int, name: str) -> str | bytes | None:
        value = self.io.IORegistryEntryCreateCFProperty(entry, self.string(name), None, 0)
        kind = self.cf.CFGetTypeID(value) if value else None
        if kind == self.cf.CFDataGetTypeID():
            size = self.cf.CFDataGetLength(value)
            return ctypes.string_at(self.cf.CFDataGetBytePtr(value), size)
        if kind == self.cf.CFStringGetTypeID():
            text = ctypes.create_string_buffer(1024)
            self.cf.CFStringGetCString(value, text, len(text), UTF8)
            return text.value.decode()
        return None

    def mac_address(self) -> bytes | None:
        callbacks = [
            ctypes.addressof(ctypes.c_char.in_dll(self.cf, f"kCFTypeDictionary{kind}CallBacks"))
            for kind in ("Key", "Value")
        ]
        main = self.cf.CFDictionaryCreateMutable(None, 0, *callbacks)
        true = c_void_p.in_dll(self.cf, "kCFBooleanTrue")
        self.cf.CFDictionarySetValue(main, self.string("IOPrimaryInterface"), true)
        matching = self.io.IOServiceMatching(b"IOEthernetInterface")
        self.cf.CFDictionarySetValue(matching, self.string("IOPropertyMatch"), main)
        interface = self.io.IOServiceGetMatchingService(0, matching)
        parent = c_u32()
        self.io.IORegistryEntryGetParentEntry(interface, b"IOService", ctypes.byref(parent))
        return self.read(parent.value, "IOMACAddress")


def read_identity() -> dict:
    if sys.platform != "darwin":
        raise ExportError("Not a Mac")
    if platform.machine() == "arm64":
        raise ExportError("Apple only accepts Intel Macs")
    iokit = IOKit()
    values = {name: iokit.read(iokit.entry(path), name) for name, (path, _) in WANTED.items()}
    for name, (_, kind) in WANTED.items():
        if kind is bytes and isinstance(values[name], str):  # NVRAM values can be str or bytes
            values[name] = values[name].encode()
    values["IOMACAddress"] = iokit.mac_address()
    disk = subprocess.run(
        ["/usr/sbin/diskutil", "info", "-plist", "/"], check=True, stdout=subprocess.PIPE
    ).stdout
    return {
        "iokit": {name: value for name, value in values.items() if value},
        "root_disk_uuid": plistlib.loads(disk).get("VolumeUUID", ""),
    }


def write_private(path: str | os.PathLike, data: bytes) -> None:
    with os.fdopen(os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "wb") as f:
        f.write(data)


def export(path: str) -> None:
    try:
        identity = read_identity()
        if wrong := problems(identity):
            raise ExportError("Invalid identity: " + ", ".join(wrong))
        write_private(path, plistlib.dumps(identity))
    except FileExistsError:
        sys.exit(f"{path} already exists")
    except (ExportError, OSError, subprocess.CalledProcessError) as e:
        sys.exit(str(e))
    print(f"Wrote {path}. Keep it private.")


if __name__ == "__main__":
    export(sys.argv[1] if len(sys.argv) > 1 else "hardware.plist")
