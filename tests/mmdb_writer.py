"""Generador mínimo de ficheros MaxMind DB para los tests (según la especificación
pública del formato). Reutiliza las cadenas repetidas con punteros para que el
lector también pruebe esa parte."""

from __future__ import annotations

import ipaddress
import struct

MARKER = b"\xab\xcd\xefMaxMind.com"


class _Encoder:
    def __init__(self, use_pointers: bool):
        self.out = bytearray()
        self.seen: dict[str, int] = {}
        self.use_pointers = use_pointers

    @staticmethod
    def _ctrl(kind: int, size: int) -> bytes:
        if size < 29:
            head, extra = size, b""
        elif size < 285:
            head, extra = 29, bytes([size - 29])
        elif size < 65821:
            head, extra = 30, (size - 285).to_bytes(2, "big")
        else:
            head, extra = 31, (size - 65821).to_bytes(3, "big")
        if kind < 8:
            return bytes([(kind << 5) | head]) + extra
        return bytes([head, kind - 7]) + extra

    @staticmethod
    def _pointer(p: int) -> bytes:
        if p < 2048:
            return bytes([0x20 | (p >> 8), p & 0xFF])
        if p < 526336:
            v = p - 2048
            return bytes([0x28 | (v >> 16)]) + (v & 0xFFFF).to_bytes(2, "big")
        if p < 134744064:
            v = p - 526336
            return bytes([0x30 | (v >> 24)]) + (v & 0xFFFFFF).to_bytes(3, "big")
        return bytes([0x38]) + p.to_bytes(4, "big")

    def value(self, v) -> bytes:
        if isinstance(v, bool):
            return self._ctrl(14, int(v))
        if isinstance(v, str):
            raw = v.encode()
            return self._ctrl(2, len(raw)) + raw
        if isinstance(v, float):
            return self._ctrl(3, 8) + struct.pack(">d", v)
        if isinstance(v, int):
            if v < 0:
                return self._ctrl(8, 4) + (v & 0xFFFFFFFF).to_bytes(4, "big")
            raw = v.to_bytes((v.bit_length() + 7) // 8, "big") if v else b""
            return self._ctrl(6 if v < 2 ** 32 else 9, len(raw)) + raw
        if isinstance(v, list):
            return self._ctrl(11, len(v)) + b"".join(self.value(x) for x in v)
        if isinstance(v, dict):
            body = b""
            for k, x in v.items():
                body += self._key(k) + self.value(x)
            return self._ctrl(7, len(v)) + body
        raise TypeError(type(v))

    def _key(self, k: str) -> bytes:
        # las claves repetidas se escriben como puntero a la primera aparición
        if self.use_pointers and k in self.seen:
            return self._pointer(self.seen[k])
        return self.value(k)

    def add(self, record) -> int:
        """Añade un registro a la sección de datos y devuelve su offset."""
        offset = len(self.out)
        if isinstance(record, dict) and self.use_pointers:
            # registrar las claves de este mapa: offset de cada clave escrita en claro
            body = b""
            head = self._ctrl(7, len(record))
            pos = offset + len(head)
            for k, x in record.items():
                kb = self._key(k)
                if k not in self.seen:
                    self.seen[k] = pos
                body += kb
                pos += len(kb)
                vb = self.value(x)
                body += vb
                pos += len(vb)
            self.out += head + body
        else:
            self.out += self.value(record)
        return offset


def write_mmdb(path, networks: dict[str, object], record_size: int = 24,
               ip_version: int = 6, database_type: str = "Test-DB", use_pointers: bool = True):
    enc = _Encoder(use_pointers)
    nodes = [[None, None]]   # cada registro: ("n", índice) | ("d", offset) | None
    for net_text, record in networks.items():
        net = ipaddress.ip_network(net_text)
        data_off = enc.add(record)
        if ip_version == 6 and net.version == 4:
            bits = [0] * 96 + [(int(net.network_address) >> (31 - i)) & 1 for i in range(net.prefixlen)]
        else:
            n = net.max_prefixlen
            bits = [(int(net.network_address) >> (n - 1 - i)) & 1 for i in range(net.prefixlen)]
        node = 0
        for depth, bit in enumerate(bits):
            if depth == len(bits) - 1:
                nodes[node][bit] = ("d", data_off)
                break
            nxt = nodes[node][bit]
            if nxt is None:
                nodes.append([None, None])
                nxt = ("n", len(nodes) - 1)
                nodes[node][bit] = nxt
            assert nxt[0] == "n", "redes solapadas no soportadas en el generador"
            node = nxt[1]

    count = len(nodes)

    def rec(r):
        if r is None:
            return count
        return r[1] if r[0] == "n" else count + 16 + r[1]

    tree = bytearray()
    for left, right in nodes:
        lv, rv = rec(left), rec(right)
        if record_size == 24:
            tree += lv.to_bytes(3, "big") + rv.to_bytes(3, "big")
        elif record_size == 28:
            tree += (lv & 0xFFFFFF).to_bytes(3, "big")
            tree.append(((lv >> 24) & 0x0F) << 4 | ((rv >> 24) & 0x0F))
            tree += (rv & 0xFFFFFF).to_bytes(3, "big")
        else:
            tree += lv.to_bytes(4, "big") + rv.to_bytes(4, "big")

    meta = _Encoder(False).value({
        "node_count": count, "record_size": record_size, "ip_version": ip_version,
        "database_type": database_type, "languages": ["en", "es"],
        "binary_format_major_version": 2, "binary_format_minor_version": 0,
        "build_epoch": 1760000000, "description": {"en": "test"}})
    with open(path, "wb") as fh:
        fh.write(bytes(tree) + b"\x00" * 16 + bytes(enc.out) + MARKER + meta)
