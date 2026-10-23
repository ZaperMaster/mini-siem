"""Notificaciones por nivel: Telegram, ntfy, Discord, Slack, webhook genérico y email.

Cada canal decide:
    min_level     nivel mínimo para avisar
    on            incidents (por defecto): al crearse un incidente y cuando sube de nivel
                  alerts: cada alerta (más ruido)
    quiet_hours   "23:00-07:30": en ese horario solo pasa quiet_min_level (por defecto critical)
    max_per_hour  límite de mensajes; lo que se pase se cuenta y se avisa en el siguiente

Los envíos van en un hilo aparte para no frenar la ingesta.
"""

from __future__ import annotations

import base64
import json
import logging
import smtplib
import ssl
import threading
import time
import urllib.error
import urllib.request
from collections import deque
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from datetime import datetime
from email.message import EmailMessage

from .rules import LEVELS

log = logging.getLogger(__name__)

LEVEL_ES = {"critical": "CRÍTICO", "high": "ALTO", "medium": "MEDIO", "low": "BAJO",
            "informational": "INFO"}
ICON = {"critical": "🔴", "high": "🟠", "medium": "🟡", "low": "⚪", "informational": "⚪"}
NTFY_PRIORITY = {"critical": 5, "high": 4, "medium": 3, "low": 2, "informational": 1}


@dataclass
class Message:
    title: str
    body: str
    level: str
    link: str | None = None
    payload: dict | None = None   # datos completos para el webhook genérico

    def text(self) -> str:
        return "\n".join(x for x in (self.title, self.body, self.link) if x)


class NotifyError(Exception):
    pass


def _post(url: str, data: bytes, headers: dict, timeout: float = 10) -> None:
    req = urllib.request.Request(url, data, headers, method="POST")
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            r.read()
    except urllib.error.HTTPError as exc:
        detail = exc.read()[:200].decode("utf-8", "replace")
        raise NotifyError(f"HTTP {exc.code}: {detail}") from exc
    except OSError as exc:
        raise NotifyError(str(exc)) from exc


# --- canales -----------------------------------------------------------------------------

class Channel:
    kind = "base"
    required: tuple = ()

    def __init__(self, cfg: dict):
        missing = [k for k in self.required if not cfg.get(k)]
        if missing:
            raise ValueError(f"canal {self.kind}: falta {', '.join(missing)}")
        unresolved = [k for k, v in cfg.items() if isinstance(v, str) and "${" in v]
        if unresolved:
            raise ValueError(f"canal {self.kind}: variable de entorno sin definir en {', '.join(unresolved)}")
        self.cfg = cfg
        self.name = cfg.get("name") or self.kind
        self.min_level = cfg.get("min_level", "high")
        self.on = cfg.get("on", "incidents")
        if self.min_level not in LEVELS or self.on not in ("incidents", "alerts"):
            raise ValueError(f"canal {self.name}: min_level u on no válidos")
        self.quiet = _parse_quiet(cfg.get("quiet_hours"))
        self.quiet_min = cfg.get("quiet_min_level", "critical")
        self.max_per_hour = int(cfg.get("max_per_hour", 30))
        self.sent: deque = deque()
        self.dropped = 0
        self.lock = threading.Lock()

    def wants(self, level: str, now: datetime) -> bool:
        floor = self.min_level
        if self.quiet and _in_quiet(now, self.quiet):
            floor = max(floor, self.quiet_min, key=LEVELS.index)
        return LEVELS.index(level) >= LEVELS.index(floor)

    def take_slot(self) -> int | None:
        """None si se superó el límite por hora; si no, cuántos se omitieron antes."""
        with self.lock:
            now = time.monotonic()
            while self.sent and now - self.sent[0] > 3600:
                self.sent.popleft()
            if len(self.sent) >= self.max_per_hour:
                self.dropped += 1
                return None
            self.sent.append(now)
            dropped, self.dropped = self.dropped, 0
            return dropped

    def send(self, msg: Message) -> None:
        raise NotImplementedError


class Telegram(Channel):
    kind, required = "telegram", ("bot_token", "chat_id")

    def send(self, msg):
        url = f"https://api.telegram.org/bot{self.cfg['bot_token']}/sendMessage"
        body = {"chat_id": self.cfg["chat_id"], "text": msg.text()[:4000],
                "disable_web_page_preview": True}
        _post(url, json.dumps(body).encode(), {"Content-Type": "application/json"})


class Ntfy(Channel):
    kind, required = "ntfy", ("url",)

    def send(self, msg):
        # las cabeceras HTTP no admiten UTF-8: el título va codificado según RFC 2047
        title = "=?UTF-8?B?" + base64.b64encode(msg.title.encode()).decode() + "?="
        headers = {"Title": title, "Priority": str(NTFY_PRIORITY.get(msg.level, 3)),
                   "Tags": "rotating_light" if msg.level == "critical" else "warning"}
        if msg.link:
            headers["Click"] = msg.link
        if self.cfg.get("token"):
            headers["Authorization"] = f"Bearer {self.cfg['token']}"
        _post(self.cfg["url"], (msg.body or " ").encode(), headers)


class Discord(Channel):
    kind, required = "discord", ("url",)

    def send(self, msg):
        _post(self.cfg["url"], json.dumps({"content": msg.text()[:1900]}).encode(),
              {"Content-Type": "application/json"})


class Slack(Channel):
    kind, required = "slack", ("url",)

    def send(self, msg):
        _post(self.cfg["url"], json.dumps({"text": msg.text()}).encode(),
              {"Content-Type": "application/json"})


class Webhook(Channel):
    """JSON con text/content (válido para Slack y Discord) y los datos completos."""
    kind, required = "webhook", ("url",)

    def send(self, msg):
        body = {"text": msg.text(), "content": msg.text()[:1900], "title": msg.title,
                "level": msg.level, "link": msg.link, "data": msg.payload}
        headers = {"Content-Type": "application/json", **(self.cfg.get("headers") or {})}
        _post(self.cfg["url"], json.dumps(body, ensure_ascii=False, default=str).encode(), headers)


class Email(Channel):
    kind, required = "email", ("host", "from", "to")

    def send(self, msg):
        em = EmailMessage()
        em["Subject"] = msg.title
        em["From"] = self.cfg["from"]
        to = self.cfg["to"]
        em["To"] = ", ".join(to) if isinstance(to, list) else to
        em.set_content("\n\n".join(x for x in (msg.body, msg.link) if x))
        port = int(self.cfg.get("port", 587))
        ctx = ssl.create_default_context()
        try:
            if port == 465:
                server = smtplib.SMTP_SSL(self.cfg["host"], port, context=ctx, timeout=15)
            else:
                server = smtplib.SMTP(self.cfg["host"], port, timeout=15)
                if self.cfg.get("starttls", True):
                    server.starttls(context=ctx)
            with server:
                if self.cfg.get("user"):
                    server.login(self.cfg["user"], self.cfg.get("password", ""))
                server.send_message(em)
        except (OSError, smtplib.SMTPException) as exc:
            raise NotifyError(str(exc)) from exc


KINDS = {c.kind: c for c in (Telegram, Ntfy, Discord, Slack, Webhook, Email)}


def _parse_quiet(text):
    if not text:
        return None
    try:
        a, b = str(text).split("-")
        to_min = lambda s: int(s.split(":")[0]) * 60 + int(s.split(":")[1] if ":" in s else 0)
        return to_min(a.strip()), to_min(b.strip())
    except (ValueError, IndexError) as exc:
        raise ValueError(f"quiet_hours no válido: {text!r} (usa \"23:00-07:30\")") from exc


def _in_quiet(now: datetime, quiet) -> bool:
    start, end = quiet
    m = now.hour * 60 + now.minute
    return start <= m < end if start < end else (m >= start or m < end)


# --- notificador ----------------------------------------------------------------------------

class Notifier:
    """Listener de SQLiteStore: recibe (alerta, cambio de incidente) y avisa."""

    def __init__(self, channels: list[Channel], tz=None, public_url: str | None = None,
                 clock=datetime.now, synchronous: bool = False):
        self.channels = channels
        self.tz = tz
        self.public_url = (public_url or "").rstrip("/") or None
        self.clock = clock
        self.pool = None if synchronous else ThreadPoolExecutor(2, thread_name_prefix="notify")
        self.errors: dict[str, str] = {}

    @classmethod
    def from_config(cls, cfg: dict) -> "Notifier":
        channels = []
        for i, c in enumerate(cfg.get("notifications") or []):
            kind = (c or {}).get("type")
            if kind not in KINDS:
                raise ValueError(f"notifications[{i}]: type debe ser uno de {', '.join(KINDS)}")
            channels.append(KINDS[kind](c))
        public = ((cfg.get("web") or {}).get("public_url"))
        return cls(channels, cfg.get("tz"), public)

    def __call__(self, alert: dict, update: dict | None) -> None:
        now = self.clock(self.tz) if self.tz else self.clock()
        for ch in self.channels:
            msg = self._message(ch, alert, update)
            if msg and ch.wants(msg.level, now):
                self._dispatch(ch, msg)

    def _message(self, ch: Channel, alert: dict, update: dict | None) -> Message | None:
        level = alert["rule"]["level"]
        if ch.on == "alerts":
            link = f"{self.public_url}/#alerta/{alert['id']}" if self.public_url and alert.get("id") else None
            return Message(f"{ICON[level]} [{LEVEL_ES[level]}] {alert['rule']['title']}",
                           alert["summary"], level, link, alert)
        if not update or not (update["created"] or update["escalated"]):
            return None
        inc = update["incident"]
        lv = inc["level"]
        what = "Nuevo incidente" if update["created"] else \
            f"Incidente sube de {LEVEL_ES[update['previous_level']].lower()} a {LEVEL_ES[lv].lower()}"
        ents = ", ".join(e.split("=", 1)[1] for e in inc["entities"][:4])
        body = f"{alert['summary']}\n{inc['alert_count']} alerta(s)" + (f" · {ents}" if ents else "")
        link = f"{self.public_url}/#incidente/{inc['id']}" if self.public_url else None
        return Message(f"{ICON[lv]} [{LEVEL_ES[lv]}] {what} #{inc['id']}: {inc['title']}",
                       body, lv, link, {"incident": inc, "alert": alert})

    def _dispatch(self, ch: Channel, msg: Message) -> None:
        dropped = ch.take_slot()
        if dropped is None:
            log.warning("notificación a %s omitida: límite de %d/h", ch.name, ch.max_per_hour)
            return
        if dropped:
            msg.body += f"\n(+{dropped} avisos omitidos por el límite de {ch.max_per_hour}/h)"
        if self.pool:
            self.pool.submit(self._send, ch, msg)
        else:
            self._send(ch, msg)

    def _send(self, ch: Channel, msg: Message) -> bool:
        try:
            ch.send(msg)
            self.errors.pop(ch.name, None)
            return True
        except NotifyError as exc:
            self.errors[ch.name] = str(exc)
            log.warning("notificación a %s falló: %s", ch.name, exc)
            return False

    def test(self) -> list[tuple[str, bool, str]]:
        """Envía un mensaje de prueba a cada canal (sin filtros) y devuelve el resultado."""
        out = []
        for ch in self.channels:
            msg = Message("🧪 Mini-SIEM: notificación de prueba",
                          f"Canal '{ch.name}' configurado (avisa desde nivel {ch.min_level},"
                          f" por {'incidente' if ch.on == 'incidents' else 'alerta'}).",
                          "informational", self.public_url)
            ok = self._send(ch, msg)
            out.append((ch.name, ok, self.errors.get(ch.name, "")))
        return out
