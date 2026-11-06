"""Entradas en tiempo real: servidor syslog (UDP, TCP y TLS), tail de ficheros y
lectura del Event Log de Windows con wevtutil (local o remoto)."""

from __future__ import annotations

import asyncio
import json
import logging
import os
import re
import subprocess
import time
from pathlib import Path
from typing import Callable

from .parsers import parse_line
from .parsers.windows import normalize_windows, parse_xml_events

log = logging.getLogger(__name__)

# handler(línea, tipo, host_por_defecto)
LineHandler = Callable[[str, str, "str | None"], None]


class Pipeline:
    """parsear -> enriquecer -> detectar -> guardar."""

    def __init__(self, engine, store=None, tz=None, enrich=None):
        self.engine = engine
        self.store = store
        self.tz = tz or engine.tz
        self.enrich = enrich  # callable(evento) que añade GeoIP, amenazas, inventario...
        self.on_event: list = []  # callable(evento) tras procesarlo (p. ej. heartbeat)
        self.count = 0

    def handle_line(self, line: str, kind: str, host: str | None = None) -> list[dict]:
        try:
            events = parse_line(line, kind, self.tz, host)
        except Exception:
            log.exception("no se pudo parsear (%s): %.200s", kind, line)
            return []
        return self.handle_events(events)

    def handle_events(self, events) -> list[dict]:
        alerts = []
        for ev in events:
            self.count += 1
            if self.enrich:
                try:
                    self.enrich(ev)
                except Exception:
                    log.exception("error enriqueciendo evento")
            alerts += self.engine.process(ev)
            for hook in self.on_event:
                try:
                    hook(ev)
                except Exception:
                    log.exception("error en hook de evento")
            if self.store:
                self.store.add_event(ev)
        return alerts


# --- syslog --------------------------------------------------------------------

MAX_FRAME = 256 * 1024


class IngestQueue:
    """Cola entre la red y el pipeline. TCP/TLS esperan si está llena (el emisor
    frena en lugar de perder mensajes); UDP no puede esperar, así que lo que no
    cabe se descarta y se cuenta."""

    def __init__(self, pipeline: "Pipeline", maxsize: int = 20000):
        self.pipeline = pipeline
        self.q: asyncio.Queue = asyncio.Queue(maxsize)
        self.maxsize = maxsize
        self.stats = {"received": {"udp": 0, "tcp": 0, "tls": 0, "import": 0}, "dropped": 0,
                      "processed": 0, "max_depth": 0, "connections": 0, "rejected_frames": 0,
                      "rejected_senders": 0}
        self.senders: dict[str, float] = {}
        self.allow = None      # IPSet de emisores permitidos; None = todos

    def set_allow(self, nets) -> None:
        from .enrich import IPSet
        if not nets:
            self.allow = None
            return
        self.allow = IPSet()
        for n in nets:
            if not self.allow.add(str(n)):
                raise ValueError(f"inputs.syslog.allow: IP o red no válida: {n}")

    def permitted(self, peer: str) -> bool:
        """Un equipo de fuera de la lista no puede inyectar eventos falsos."""
        if self.allow is None or peer in self.allow:
            return True
        self.stats["rejected_senders"] += 1
        return False

    def _note(self, transport: str, peer: str):
        self.stats["received"][transport] += 1
        self.senders[peer] = time.time()
        depth = self.q.qsize()
        if depth > self.stats["max_depth"]:
            self.stats["max_depth"] = depth

    def offer(self, line: str, kind: str, peer: str, transport: str = "udp") -> bool:
        self._note(transport, peer)
        try:
            self.q.put_nowait((line, kind, peer))
            return True
        except asyncio.QueueFull:
            self.stats["dropped"] += 1
            return False

    async def put(self, line: str, kind: str, peer: str, transport: str = "tcp") -> None:
        self._note(transport, peer)
        await self.q.put((line, kind, peer))

    async def consume(self):
        n = 0
        while True:
            line, kind, peer = await self.q.get()
            try:
                self.pipeline.handle_line(line, kind, peer)
            except Exception:
                log.exception("error procesando mensaje de %s", peer)
            self.stats["processed"] += 1
            n += 1
            if n % 200 == 0:
                await asyncio.sleep(0)  # deja respirar a los receptores en ráfagas

    def snapshot(self) -> dict:
        return {**self.stats, "received": dict(self.stats["received"]), "depth": self.q.qsize(),
                "capacity": self.maxsize, "senders": len(self.senders)}


async def read_frames(reader: asyncio.StreamReader):
    """Mensajes de un flujo syslog TCP/TLS. Admite los dos framings de RFC 6587:
    conteo de octetos ("123 <34>1 ...") y fin de línea."""
    while True:
        first = await reader.read(1)
        if not first:
            return
        if first in b"\r\n":
            continue
        if first.isdigit():
            digits = first
            while len(digits) < 8:
                c = await reader.read(1)
                if not c:
                    return
                if c == b" ":
                    break
                if not c.isdigit():  # no era un conteo: es un mensaje que empieza por cifra
                    rest = await reader.readuntil(b"\n") if c != b"\n" else b""
                    yield (digits + c + rest).decode("utf-8", "replace").rstrip("\r\n")
                    digits = None
                    break
                digits += c
            if digits is None:
                continue
            n = int(digits)
            if n > MAX_FRAME:
                raise ValueError(f"mensaje de {n} bytes (máximo {MAX_FRAME})")
            yield (await reader.readexactly(n)).decode("utf-8", "replace").rstrip("\r\n")
        else:
            try:
                rest = await reader.readuntil(b"\n")
            except asyncio.IncompleteReadError as exc:
                rest = exc.partial
            except asyncio.LimitOverrunError:
                raise ValueError("línea demasiado larga sin salto de línea")
            line = (first + rest).decode("utf-8", "replace").rstrip("\r\n")
            if line:
                yield line


class _UDP(asyncio.DatagramProtocol):
    def __init__(self, queue: IngestQueue):
        self.queue = queue

    def datagram_received(self, data, addr):
        if not self.queue.permitted(addr[0]):
            return
        # RFC 5426: un datagrama = un mensaje (solo se parte si trae varios syslog seguidos)
        text = data.decode("utf-8", "replace").strip("\r\n\x00")
        lines = text.splitlines()
        if len(lines) > 1 and all(ln.startswith("<") for ln in lines):
            for ln in lines:
                self.queue.offer(ln, "syslog", addr[0])
        elif text:
            self.queue.offer(text, "syslog", addr[0])


def tls_context(cfg: dict):
    import ssl
    ctx = ssl.create_default_context(ssl.Purpose.CLIENT_AUTH)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    ctx.load_cert_chain(cfg["cert"], cfg["key"])
    if cfg.get("ca"):  # exigir certificado de cliente firmado por esta CA
        ctx.verify_mode = ssl.CERT_REQUIRED
        ctx.load_verify_locations(cfg["ca"])
    return ctx


async def serve_syslog(queue: IngestQueue, host: str, udp_port: int | None, tcp_port: int | None,
                       tls: dict | None = None):
    loop = asyncio.get_running_loop()
    servers = []
    if udp_port:
        await loop.create_datagram_endpoint(lambda: _UDP(queue), local_addr=(host, udp_port))
        log.info("syslog UDP escuchando en %s:%s", host, udp_port)

    def make_client(transport: str):
        async def client(reader: asyncio.StreamReader, writer: asyncio.StreamWriter):
            peer = (writer.get_extra_info("peername") or ("?",))[0]
            if not queue.permitted(peer):
                writer.close()
                return
            queue.stats["connections"] += 1
            try:
                async for msg in read_frames(reader):
                    if msg:
                        await queue.put(msg, "syslog", peer, transport)
            except (ValueError, asyncio.IncompleteReadError) as exc:
                queue.stats["rejected_frames"] += 1
                log.warning("syslog %s de %s: %s; se cierra la conexión", transport, peer, exc)
            except (ConnectionError, OSError):
                pass
            finally:
                writer.close()
        return client

    if tcp_port:
        servers.append(await asyncio.start_server(make_client("tcp"), host, tcp_port, limit=MAX_FRAME))
        log.info("syslog TCP escuchando en %s:%s", host, tcp_port)
    if tls and tls.get("port"):
        servers.append(await asyncio.start_server(make_client("tls"), host, tls["port"],
                                                  ssl=tls_context(tls), limit=MAX_FRAME))
        log.info("syslog TLS escuchando en %s:%s%s", host, tls["port"],
                 " (con certificado de cliente)" if tls.get("ca") else "")
    await asyncio.gather(*(srv.serve_forever() for srv in servers), asyncio.Event().wait())


# --- ficheros ------------------------------------------------------------------

async def tail_file(path: str, kind: str, handler: LineHandler, host: str | None = None,
                    from_start: bool = False, interval: float = 1.0):
    """`tail -F` sencillo: sigue el fichero y detecta rotación/truncado."""
    p = Path(path)
    pos, ident, buf = None, None, b""
    log.info("siguiendo %s (%s)", path, kind)
    while True:
        try:
            st = p.stat()
        except FileNotFoundError:
            await asyncio.sleep(interval)
            continue
        if pos is None:
            pos = 0 if from_start else st.st_size
            ident = st.st_ino
        if st.st_ino != ident or st.st_size < pos:
            log.info("%s rotado, se lee desde el principio", path)
            pos, ident, buf = 0, st.st_ino, b""
        if st.st_size > pos:
            with open(p, "rb") as fh:
                fh.seek(pos)
                chunk = fh.read()
                pos = fh.tell()
            *lines, buf = (buf + chunk).split(b"\n")
            for raw in lines:
                handler(raw.decode("utf-8", "replace"), kind, host)
        await asyncio.sleep(interval)


# --- Windows Event Log -----------------------------------------------------------

def _wevtutil(args: list[str]) -> str:
    out = subprocess.run(["wevtutil", *args], capture_output=True, timeout=60)
    if out.returncode != 0:
        raise RuntimeError(out.stderr.decode("utf-8", "replace").strip() or f"wevtutil rc={out.returncode}")
    return out.stdout.decode("utf-8", "replace")


async def poll_windows(pipeline: Pipeline, channel: str = "Security", remote: str | None = None,
                       interval: float = 5.0, state_file: str | Path | None = None,
                       batch: int = 500):
    """Lee eventos nuevos con wevtutil. Security necesita consola de administrador.
    `remote` usa /r: (requiere permisos sobre el equipo remoto)."""
    base = ["qe", channel, "/f:xml", "/e:Events"] + ([f"/r:{remote}"] if remote else [])
    state_path = Path(state_file) if state_file else None
    key = f"{remote or 'local'}:{channel}"
    state = json.loads(state_path.read_text()) if state_path and state_path.exists() else {}
    last = state.get(key)
    error_logged = False
    log.info("leyendo Event Log %s en %s", channel, remote or "este equipo")

    while True:
        try:
            if last is None:  # primer arranque: empezar desde el evento más reciente
                newest = parse_xml_events(await asyncio.to_thread(_wevtutil, base + ["/c:1", "/rd:true"]))
                last = newest[0]["RecordId"] if newest else 0
            xml = await asyncio.to_thread(
                _wevtutil, base + [f"/q:*[System[(EventRecordID>{last})]]", f"/c:{batch}"])
            records = sorted(parse_xml_events(xml), key=lambda r: r["RecordId"])
            if records:
                pipeline.handle_events(normalize_windows(r, pipeline.tz) for r in records)
                last = records[-1]["RecordId"]
                if state_path:
                    if pipeline.store:
                        pipeline.store.flush()  # el marcador no avanza por delante de lo guardado
                    state[key] = last
                    state_path.parent.mkdir(parents=True, exist_ok=True)
                    state_path.write_text(json.dumps(state))
            error_logged = False
            if len(records) == batch:
                continue  # hay más pendientes
        except (RuntimeError, OSError, subprocess.SubprocessError) as exc:
            if not error_logged:
                log.error("Event Log %s: %s", key, exc)
                error_logged = True
        await asyncio.sleep(interval)


async def periodic_flush(store, every: float = 2.0):
    while True:
        await asyncio.sleep(every)
        store.flush()


def is_windows() -> bool:
    return os.name == "nt"
