"""Lector mínimo de bases de datos MaxMind DB (.mmdb), en Python puro.

Sirve para GeoLite2 (MaxMind) y para DB-IP Lite (gratis, sin registro). Sigue la
especificación pública del formato: árbol binario de búsqueda + sección de datos.
Si está instalado el paquete `maxminddb` se puede usar ese en su lugar; este
existe para no depender de nada que haya que compilar.
"""

from __future__ import annotations

import ipaddress
import mmap
import struct
from pathlib import Path

METADATA_MARKER = b"\xab\xcd\xefMaxMind.com"


class InvalidDatabaseError(ValueError):
    pass


class _Decoder:
    def __init__(self, buf, pointer_base: int):
        self.buf = buf
        self.base = pointer_base

    def decode(self, offset: int):
        """Devuelve (valor, offset siguiente)."""
        ctrl = self.buf[offset]
        offset += 1
        kind = ctrl >> 5
        if kind == 1:  # puntero: se sigue y se continúa tras los bytes del puntero
            ptr, offset = self._pointer(ctrl, offset)
            value, _ = self.decode(self.base + ptr)
            return value, offset
        if kind == 0:  # tipo extendido
            kind = 7 + self.buf[offset]
            offset += 1
            if kind < 8:
                raise InvalidDatabaseError(f"tipo extendido no válido en {offset}")
        size, offset = self._size(ctrl, offset)
        b = self.buf
        if kind == 2:   # utf-8
            return bytes(b[offset:offset + size]).decode("utf-8"), offset + size
        if kind == 3:   # double
            return struct.unpack(">d", b[offset:offset + 8])[0], offset + 8
        if kind == 4:   # bytes
            return bytes(b[offset:offset + size]), offset + size
        if kind in (5, 6, 9, 10):  # uint16/32/64/128
            return int.from_bytes(b[offset:offset + size], "big"), offset + size
        if kind == 7:   # map
            out = {}
            for _ in range(size):
                key, offset = self.decode(offset)
                out[key], offset = self.decode(offset)
            return out, offset
        if kind == 8:   # int32
            raw = int.from_bytes(b[offset:offset + size], "big")
            if size == 4 and raw & 0x80000000:
                raw -= 1 << 32
            return raw, offset + size
        if kind == 11:  # array
            out = []
            for _ in range(size):
                v, offset = self.decode(offset)
                out.append(v)
            return out, offset
        if kind == 14:  # boolean: el valor va en el tamaño
            return bool(size), offset
        if kind == 15:  # float
            return struct.unpack(">f", b[offset:offset + 4])[0], offset + 4
        raise InvalidDatabaseError(f"tipo de dato no soportado: {kind}")

    def _size(self, ctrl: int, offset: int):
        size = ctrl & 0x1F
        if size < 29:
            return size, offset
        n = size - 28
        raw = int.from_bytes(self.buf[offset:offset + n], "big")
        return (29, 285, 65821)[n - 1] + raw, offset + n

    def _pointer(self, ctrl: int, offset: int):
        ss = (ctrl >> 3) & 0x3
        vvv = ctrl & 0x7
        b = self.buf
        if ss == 0:
            return (vvv << 8) | b[offset], offset + 1
        if ss == 1:
            return ((vvv << 16) | int.from_bytes(b[offset:offset + 2], "big")) + 2048, offset + 2
        if ss == 2:
            return ((vvv << 24) | int.from_bytes(b[offset:offset + 3], "big")) + 526336, offset + 3
        return int.from_bytes(b[offset:offset + 4], "big"), offset + 4


class Reader:
    def __init__(self, path: str | Path):
        self.path = Path(path)
        with open(self.path, "rb") as fh:
            self.buf = mmap.mmap(fh.fileno(), 0, access=mmap.ACCESS_READ)
        start = self.buf.rfind(METADATA_MARKER, max(0, len(self.buf) - 128 * 1024))
        if start < 0:
            raise InvalidDatabaseError(f"{path}: no parece una base de datos MMDB")
        start += len(METADATA_MARKER)
        self.metadata, _ = _Decoder(self.buf, start).decode(start)
        md = self.metadata
        self.node_count = md["node_count"]
        self.record_size = md["record_size"]
        if self.record_size not in (24, 28, 32):
            raise InvalidDatabaseError(f"record_size no soportado: {self.record_size}")
        self.ip_version = md["ip_version"]
        self.node_bytes = self.record_size * 2 // 8
        tree_size = self.node_bytes * self.node_count
        self.data = _Decoder(self.buf, tree_size + 16)
        self.data_start = tree_size + 16
        self._ipv4_start = None

    @property
    def database_type(self) -> str:
        return self.metadata.get("database_type", "?")

    def _record(self, node: int, bit: int) -> int:
        b = self.buf
        o = node * self.node_bytes
        if self.record_size == 24:
            o += bit * 3
            return int.from_bytes(b[o:o + 3], "big")
        if self.record_size == 28:
            if bit == 0:
                return ((b[o + 3] & 0xF0) << 20) | int.from_bytes(b[o:o + 3], "big")
            return ((b[o + 3] & 0x0F) << 24) | int.from_bytes(b[o + 4:o + 7], "big")
        o += bit * 4
        return int.from_bytes(b[o:o + 4], "big")

    def _start_node(self, bits: int) -> int:
        if self.ip_version == 6 and bits == 32:
            if self._ipv4_start is None:  # IPv4 vive bajo ::/96 en un árbol IPv6
                node = 0
                for _ in range(96):
                    if node >= self.node_count:
                        break
                    node = self._record(node, 0)
                self._ipv4_start = node
            return self._ipv4_start
        return 0

    def get(self, ip: str):
        addr = ipaddress.ip_address(ip)
        if addr.version == 6 and self.ip_version == 4:
            return None
        packed = int.from_bytes(addr.packed, "big")
        bits = addr.max_prefixlen
        node = self._start_node(bits)
        for i in range(bits):
            if node >= self.node_count:
                break
            node = self._record(node, (packed >> (bits - 1 - i)) & 1)
        if node == self.node_count:  # sin datos
            return None
        if node < self.node_count:
            raise InvalidDatabaseError("árbol de búsqueda incompleto")
        offset = (node - self.node_count) - 16 + self.data_start
        return self.data.decode(offset)[0]

    def close(self) -> None:
        self.buf.close()
