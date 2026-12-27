"""Run the NAC functions of Apple's IMDAppleServices in an x86-64 emulator."""

import plistlib
import struct
from collections.abc import Callable
from hashlib import sha256
from itertools import count
from pathlib import Path
from random import Random, SystemRandom
from typing import Any

try:
    import unicorn
    from unicorn import x86_const as x86
except ImportError:
    unicorn = None

BINARY_SHA256 = (  # same code, different signature
    "ba024aac6b3cc5ce09844bd3dcec74aee12f75939620118009a6ffc757783aac",  # 757.8
    "74c2a8fe826a478f14f6e17b3709a8b315e8c0e0e34e3fba6b9c4eee2f4516e9",  # 757.7
)
X86_64 = 0x01000007

NAC_INIT = 0xB1DB0
NAC_KEY_ESTABLISHMENT = 0xB1DD0
NAC_SIGN = 0xB1DF0

PAGE = 0x1000
IMAGE = 0x1_0000_0000
STUBS = 0x2_0000_0000
STACK = 0x3_0000_0000
STACK_SIZE = 0x100000
HEAP = 0x4_0000_0000
HEAP_STEP = 0x100000

LC_SEGMENT_64 = 0x19
LC_SYMTAB = 0x2
LC_DYSYMTAB = 0xB
LC_DYLD_INFO_ONLY = 0x80000022
SYMBOL_POINTER_SECTIONS = (6, 7)  # non-lazy, lazy
INDIRECT_SYMBOL_FLAGS = 0xC0000000  # local, absolute

# Every import gets one slot: a function traps to the host and returns, data holds its value
SLOT = 8
TRAP = bytes.fromhex("0f05 c3").ljust(SLOT, b"\xcc")  # syscall; ret

VOLUME_UUID_KEY = "DAVolumeUUID"
DATA_IMPORTS = {
    "__stack_chk_guard": None,
    "kCFAllocatorDefault": None,
    "kCFBooleanTrue": True,
    "kDADiskDescriptionVolumeUUIDKey": VOLUME_UUID_KEY,
    "kIOMasterPortDefault": None,
}
TYPE_IDS = {str: 1, bytes: 2}

FUNCTION_IMPORTS: dict[str, Callable] = {}


class NacError(Exception):
    pass


def x86_64_slice(data: bytes) -> bytes:
    try:
        magic, slices = struct.unpack_from(">II", data)
        if magic == 0xCAFEBABE:
            for i in range(slices):
                cpu, _, offset, size, _ = struct.unpack_from(">5I", data, 8 + 20 * i)
                if cpu == X86_64 and offset + size <= len(data):
                    return data[offset : offset + size]
    except struct.error:
        pass
    raise NacError("No x86-64 slice in the binary")


def _page_align(size: int) -> int:
    return (size + PAGE - 1) & -PAGE


def _uleb128(data: bytes, pos: int) -> tuple[int, int]:
    value = shift = 0
    while True:
        value |= (data[pos] & 0x7F) << shift
        shift += 7
        pos += 1
        if data[pos - 1] < 0x80:
            return value, pos


# Addresses of the pointers to slide, from the opcodes in <mach-o/loader.h>
def _rebase_addresses(code: bytes, segments: list[int]) -> list[int]:
    addresses = []
    pos = address = 0
    while pos < len(code):
        opcode, value = code[pos] & 0xF0, code[pos] & 0x0F
        pos += 1
        times = skip = 0
        if opcode == 0x00:  # DONE
            break
        elif opcode == 0x10:  # SET_TYPE_IMM
            if value != 1:
                raise NacError(f"Unsupported rebase type {value}")
        elif opcode == 0x20:  # SET_SEGMENT_AND_OFFSET_ULEB
            offset, pos = _uleb128(code, pos)
            address = segments[value] + offset
        elif opcode == 0x30:  # ADD_ADDR_ULEB
            offset, pos = _uleb128(code, pos)
            address += offset
        elif opcode == 0x40:  # ADD_ADDR_IMM_SCALED
            address += value * 8
        elif opcode == 0x50:  # DO_REBASE_IMM_TIMES
            times = value
        elif opcode == 0x60:  # DO_REBASE_ULEB_TIMES
            times, pos = _uleb128(code, pos)
        elif opcode == 0x70:  # DO_REBASE_ADD_ADDR_ULEB
            times = 1
            skip, pos = _uleb128(code, pos)
        elif opcode == 0x80:  # DO_REBASE_ULEB_TIMES_SKIPPING_ULEB
            times, pos = _uleb128(code, pos)
            skip, pos = _uleb128(code, pos)
        else:
            raise NacError(f"Unsupported rebase opcode {opcode:#x}")
        for _ in range(times):
            addresses.append(address)
            address += 8 + skip
    return addresses


def _parse_hardware(data: bytes) -> tuple[dict[str, str | bytes], str]:
    try:
        hardware = plistlib.loads(data)
        iokit, disk = hardware["iokit"], hardware["root_disk_uuid"]
        valid = isinstance(disk, str) and all(isinstance(v, str | bytes) for v in iokit.values())
    except Exception as error:
        raise NacError(f"hardware.plist is invalid: {error!r}") from error
    if not valid:
        raise NacError("hardware.plist is invalid: wrong type of value")
    return iokit, disk


def _import(name: str) -> Callable[[Callable], Callable]:
    def register(function: Callable) -> Callable:
        FUNCTION_IMPORTS[name] = function
        return function

    return register


class _Process:
    def __init__(self, binary: bytes, iokit: dict[str, str | bytes], disk: str, random: Random):
        self.iokit = iokit
        self.disk = disk
        self.random = random
        self.arg_registers = [
            getattr(x86, f"UC_X86_REG_{name}") for name in ("RDI", "RSI", "RDX", "RCX", "R8", "R9")
        ]
        self.imports: list[str] = []
        self.objects: dict[int, Any] = {}  # by reference
        self.references = count(0x1000, 16)  # never mapped, and io_object_t is 32 bits
        self.allocated: dict[int, int] = {}  # address: size
        self.spare: dict[int, list[int]] = {}  # size: addresses
        self.heap_top = self.heap_end = HEAP
        self.uc = unicorn.Uc(unicorn.UC_ARCH_X86, unicorn.UC_MODE_64)
        self.uc.mem_map(STACK, STACK_SIZE)
        self._load(binary)
        self.uc.hook_add(unicorn.UC_HOOK_INSN, self._trap, None, 1, 0, x86.UC_X86_INS_SYSCALL)

    def _load(self, binary: bytes) -> None:
        commands, pos = [], 32
        for _ in range(struct.unpack_from("<I", binary, 16)[0]):
            command, size = struct.unpack_from("<II", binary, pos)
            commands.append((command, pos + 8))
            pos += size
        offsets = dict(commands)
        symbols, _, strings = struct.unpack_from("<3I", binary, offsets[LC_SYMTAB])
        indirect = struct.unpack_from("<I", binary, offsets[LC_DYSYMTAB] + 48)[0]
        rebase, rebase_size = struct.unpack_from("<II", binary, offsets[LC_DYLD_INFO_ONLY])

        def symbol(index: int) -> str:
            start = strings + struct.unpack_from("<I", binary, symbols + 16 * index)[0]
            return binary[start : binary.index(0, start)].decode()

        segments, pointers = [], []
        for command, pos in commands:
            if command != LC_SEGMENT_64:
                continue
            address, size, offset, file_size, _, protection, sections = struct.unpack_from(
                "<4Q3I", binary, pos + 16
            )
            segments.append(address)
            self.uc.mem_map(IMAGE + address, _page_align(size), protection)
            self.uc.mem_write(IMAGE + address, binary[offset : offset + file_size])
            self.image_end = IMAGE + address + size
            for section in range(pos + 64, pos + 64 + 80 * sections, 80):
                start, length = struct.unpack_from("<QQ", binary, section + 32)
                flags, first = struct.unpack_from("<II", binary, section + 64)
                if flags & 0xFF in SYMBOL_POINTER_SECTIONS:
                    pointers += [(start + 8 * i, first + i) for i in range(length // 8)]

        for address in _rebase_addresses(binary[rebase : rebase + rebase_size], segments):
            self._write_int(IMAGE + address, self._read_int(IMAGE + address) + IMAGE)

        slots = []
        for address, i in pointers:
            index = struct.unpack_from("<I", binary, indirect + 4 * i)[0]
            if index & INDIRECT_SYMBOL_FLAGS:
                continue
            name = symbol(index).removeprefix("_")
            self._write_int(IMAGE + address, STUBS + SLOT * len(slots))
            self.imports.append(name)
            is_data = name in DATA_IMPORTS
            slots.append(struct.pack("<Q", self._new(DATA_IMPORTS[name])) if is_data else TRAP)
        self.return_address = STUBS + SLOT * len(slots)
        code = b"".join(slots) + TRAP
        self.uc.mem_map(STUBS, _page_align(len(code)), unicorn.UC_PROT_READ | unicorn.UC_PROT_EXEC)
        self.uc.mem_write(STUBS, code)

    # Bytes are passed as pointer and length, outputs as pointers after the other arguments
    def call(self, function: int, *args: int | bytes, outputs: int = 0) -> list[int]:
        buffers = [self.malloc(8) for _ in range(outputs)]
        for buffer in buffers:
            self._write_int(buffer, 0)
        words = []
        for arg in args:
            if isinstance(arg, bytes):
                buffers.append(self.malloc(len(arg)))
                self.uc.mem_write(buffers[-1], arg)
                words += [buffers[-1], len(arg)]
            else:
                words.append(arg)
        words += buffers[:outputs]
        stack = STACK + STACK_SIZE - 8
        self._write_int(stack, self.return_address)
        self.uc.reg_write(x86.UC_X86_REG_RSP, stack)
        for register, word in zip(self.arg_registers, words, strict=False):
            self.uc.reg_write(register, word)
        try:
            self.uc.emu_start(IMAGE + function, self.return_address)
        except unicorn.UcError as error:
            address = self.uc.reg_read(x86.UC_X86_REG_RIP)
            raise NacError(f"Emulation failed at {address:#x}: {error}") from error
        status = self.uc.reg_read(x86.UC_X86_REG_EAX)
        results = [self._read_int(buffer) for buffer in buffers[:outputs]]
        for buffer in buffers:
            self.free(buffer)
        if status:
            raise NacError(f"NAC returned {status - (status >> 31 << 32)}")
        return results

    def take(self, address: int, size: int) -> bytes:
        data = bytes(self.uc.mem_read(address, size))
        self.free(address)
        return data

    def _trap(self, uc: Any, _: Any) -> None:
        name = self.imports[(uc.reg_read(x86.UC_X86_REG_RIP) - STUBS) // SLOT]
        function = FUNCTION_IMPORTS.get(name)
        if not function:
            raise NacError(f"Unexpected call to {name}")
        arity = function.__code__.co_argcount - 1
        args = [uc.reg_read(register) for register in self.arg_registers[:arity]]
        try:
            result = function(self, *args) or 0
        except Exception as error:
            raise NacError(f"{name} failed: {error}") from error
        uc.reg_write(x86.UC_X86_REG_RAX, result)

    def _read_int(self, address: int) -> int:
        return int.from_bytes(self.uc.mem_read(address, 8), "little")

    def _write_int(self, address: int, value: int, size: int = 8) -> None:
        self.uc.mem_write(address, value.to_bytes(size, "little"))

    def _new(self, value: Any) -> int:
        if value is None:
            return 0
        reference = next(self.references)
        self.objects[reference] = value
        return reference

    def _get(self, reference: int) -> Any:
        if IMAGE <= reference < self.image_end:  # constant CFString
            _, _, characters, length = struct.unpack("<4Q", self.uc.mem_read(reference, 32))
            return self.uc.mem_read(characters, length).decode("mac_roman")
        if reference not in self.objects:
            raise NacError(f"no object at {reference:#x}")
        return self.objects[reference]

    @_import("malloc")
    def malloc(self, size: int) -> int:
        size = max(size + 15 & -16, 16)
        if self.spare.get(size):
            address = self.spare[size].pop()
        else:
            address = self.heap_top
            self.heap_top += size
            if self.heap_top > self.heap_end:
                step = max(HEAP_STEP, _page_align(self.heap_top - self.heap_end))
                self.uc.mem_map(self.heap_end, step)
                self.heap_end += step
        self.allocated[address] = size
        return address

    @_import("free")
    def free(self, address: int) -> None:
        if address:
            self.spare.setdefault(self.allocated.pop(address), []).append(address)

    @_import("memcpy")
    def _memcpy(self, target: int, source: int, size: int) -> int:
        self.uc.mem_write(target, bytes(self.uc.mem_read(source, size)))
        return target

    @_import("__memset_chk")
    def _memset(self, target: int, value: int, size: int, _limit: int) -> int:
        self.uc.mem_write(target, bytes([value & 0xFF]) * size)
        return target

    @_import("__bzero")
    def _bzero(self, target: int, size: int) -> None:
        self.uc.mem_write(target, bytes(size))

    @_import("arc4random")
    def _arc4random(self) -> int:
        return self.random.getrandbits(32)

    @_import("sysctlbyname")
    @_import("statfs$INODE64")
    def _succeed(self) -> int:
        return 0

    @_import("CFRelease")
    @_import("IOObjectRelease")
    def _release(self, reference: int) -> None:
        self.objects.pop(reference, None)

    @_import("CFGetTypeID")
    def _type_id(self, reference: int) -> int:
        return TYPE_IDS.get(type(self._get(reference)), 0)

    @_import("CFStringGetTypeID")
    def _string_type_id(self) -> int:
        return TYPE_IDS[str]

    @_import("CFDataGetTypeID")
    def _data_type_id(self) -> int:
        return TYPE_IDS[bytes]

    @_import("CFDataGetLength")
    @_import("CFStringGetLength")
    def _length(self, reference: int) -> int:
        return len(self._get(reference))

    @_import("CFDataGetBytes")
    def _data_bytes(self, reference: int, start: int, length: int, target: int) -> None:
        self.uc.mem_write(target, self._get(reference)[start : start + length])

    @_import("CFStringGetMaximumSizeForEncoding")
    def _string_max_size(self, length: int) -> int:
        return length

    @_import("CFStringGetCString")
    def _string_copy(self, reference: int, target: int, size: int) -> bool:
        data = self._get(reference).encode("mac_roman") + b"\0"
        if len(data) > size:
            return False
        self.uc.mem_write(target, data)
        return True

    @_import("CFUUIDCreateString")
    def _uuid_string(self, _allocator: int, reference: int) -> int:
        return self._new(self._get(reference))

    @_import("CFDictionaryCreateMutable")
    @_import("IOServiceMatching")
    def _dictionary(self) -> int:
        return self._new({})

    @_import("CFDictionarySetValue")
    def _dictionary_set(self, dictionary: int, key: int, value: int) -> None:
        self._get(dictionary)[self._get(key)] = self._get(value)

    @_import("CFDictionaryGetValue")
    def _dictionary_get(self, dictionary: int, key: int) -> int:
        return self._new(self._get(dictionary).get(self._get(key)))

    @_import("IORegistryEntryFromPath")
    @_import("IOServiceGetMatchingService")
    def _entry(self) -> int:
        return self._new("entry")

    @_import("IOServiceGetMatchingServices")
    def _entries(self, _port: int, _matching: int, iterator: int) -> None:
        self._write_int(iterator, self._new(iter(["interface"])), 4)

    @_import("IOIteratorNext")
    def _next_entry(self, iterator: int) -> int:
        return self._new(next(self._get(iterator), None))

    @_import("IORegistryEntryGetParentEntry")
    def _parent_entry(self, _entry: int, _plane: int, parent: int) -> None:
        self._write_int(parent, self._new("parent"), 4)

    @_import("IORegistryEntryCreateCFProperty")
    def _property(self, _entry: int, name: int) -> int:
        return self._new(self.iokit.get(self._get(name)))

    @_import("DASessionCreate")
    @_import("DADiskCreateFromBSDName")
    def _disk(self) -> int:
        return self._new("disk")

    @_import("DADiskCopyDescription")
    def _disk_description(self) -> int:
        return self._new({VOLUME_UUID_KEY: self.disk})


class Nac:
    def __init__(self, folder: str | Path, random: Random | None = None):
        folder = Path(folder)
        try:
            binary, self._certificate, hardware = (
                (folder / name).read_bytes()
                for name in ("IMDAppleServices", "cert.cer", "hardware.plist")
            )
        except OSError as error:
            raise NacError(f"Can't read {error.filename}, run scrumpy nac-setup") from error
        iokit, disk = _parse_hardware(hardware)
        if sha256(binary).hexdigest() not in BINARY_SHA256:
            raise NacError("Wrong IMDAppleServices build")
        if unicorn is None:
            raise NacError("Unicorn isn't installed, run pip install 'scrumpy[nac]'")
        self._process = _Process(x86_64_slice(binary), iokit, disk, random or SystemRandom())
        self._context = 0

    def start(self) -> bytes:
        self._context, request, size = self._process.call(NAC_INIT, self._certificate, outputs=3)
        return self._process.take(request, size)

    def finish(self, reply: bytes) -> None:
        self._process.call(NAC_KEY_ESTABLISHMENT, self._context, reply)

    def sign(self, payload: bytes) -> bytes:
        signed, size = self._process.call(NAC_SIGN, self._context, payload, outputs=2)
        return self._process.take(signed, size)
