"""VPN history: who was connected when, for how long, and how much data went through.

A background thread asks every OPNsense (wg show) once a minute. Per peer:
    active   = latest handshake younger than ACTIVE_WINDOW (WireGuard renews it every 2 minutes while traffic flows)
    session  = from the first active sample to the last one (end = last handshake seen); ends after ACTIVE_WINDOW without
    traffic  = growth of the peer's transfer counters between two samples (a reset of the counters counts from 0)
Why a session ended is kept with it (end_reason): for computers with VERA-Connect from their own report (disconnected by
hand, paused in the home network, tunnel on but idle, handshake failing, computer silent), for other devices from the
keepalive of the peer and whether data still flowed at the end. Until the report of the computer is newer than the end
the reason stays provisional and is refined (end_final).
Traffic is also kept in 5-minute buckets for the charts. Old data is removed after `history_days` (setting, default 180).

API (read rights):
    GET /api/history/overview?hours=24      sessions in the range, traffic series, devices, totals
    GET /api/history/device?fw=&peer=&days=  one device: every session, data per day
"""
from __future__ import annotations

import os
import threading
import time
from datetime import datetime, timedelta, timezone

from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy import BigInteger, Boolean, DateTime, Integer, String, delete, select
from sqlalchemy.orm import Mapped, mapped_column

import core
from core import Base, now, session

SAMPLE_EVERY = float(os.environ.get("VERA_HISTORY_EVERY", "60"))
ACTIVE_WINDOW = float(os.environ.get("VERA_HISTORY_ACTIVE", "180"))
BUCKET = 300                                                    # seconds per traffic bucket


class VpnSession(Base):
    __tablename__ = "vera_vpn_session"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    firewall_id: Mapped[int] = mapped_column(Integer, index=True)
    peer_id: Mapped[int] = mapped_column(Integer, index=True)
    peer_name: Mapped[str] = mapped_column(String(128), default="")
    owner: Mapped[str] = mapped_column(String(128), default="")
    endpoint: Mapped[str] = mapped_column(String(128), default="")      # address the device connected from
    start: Mapped[datetime] = mapped_column(DateTime(timezone=True), index=True)
    last_seen: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    end: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True, index=True)
    rx: Mapped[int] = mapped_column(BigInteger, default=0)                # bytes the firewall received from the device
    tx: Mapped[int] = mapped_column(BigInteger, default=0)                # bytes sent to the device
    last_traffic: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    end_reason: Mapped[str] = mapped_column(String(64), default="")      # code, see REASONS
    end_final: Mapped[bool] = mapped_column(Boolean, default=False)


# why a session ended / why there is no handshake – code: (short text, explanation, colour class)
REASONS = {
    "user_off": ("am Rechner getrennt", "Der Tunnel wurde am Rechner von Hand getrennt (VERA-Connect).", "info"),
    "home": ("im Heimnetz pausiert", "Der Rechner ist im Heimnetz – VERA-Connect hat den Tunnel pausiert.", "info"),
    "idle": ("Tunnel an, kein Verkehr", "Der Tunnel ist am Rechner an, aber es fließen keine Daten. Ohne Keepalive erneuert WireGuard "
                                        "den Handshake nur bei Datenverkehr – das ist normal, keine Störung.", "ruhe"),
    "failing": ("Handshake scheitert", "Der Tunnel ist am Rechner an, erreicht die Firewall aber nicht (Internet weg, Port gesperrt, "
                                       "falscher Schlüssel oder Endpunkt).", "bad"),
    "silent": ("Rechner meldet sich nicht", "VERA-Connect meldet sich nicht mehr bei VERA – Rechner aus, im Standby oder ohne Internet.", "warn"),
    "no_traffic": ("kein Verkehr mehr (ohne Keepalive)", "Zuletzt flossen keine Daten, und für den Zugang ist kein Keepalive eingestellt: "
                                                         "WireGuard macht dann keinen Handshake – der Tunnel kann am Gerät noch an sein.", "ruhe"),
    "lost": ("Abbruch während Datenverkehr", "Bis zuletzt flossen Daten, dann kam kein Handshake mehr – Gerät getrennt, Netz weg oder "
                                             "Gerät ausgeschaltet.", "warn"),
    "gone": ("Gerät meldet sich nicht mehr", "Für den Zugang ist ein Keepalive eingestellt, trotzdem kommt kein Handshake mehr – Tunnel am "
                                             "Gerät getrennt, Gerät aus oder ohne Netz.", "warn"),
}


def reason_dict(code: str) -> dict:
    t = REASONS.get(code)
    return {"code": code, "text": t[0], "info": t[1], "art": t[2]} if t else {"code": code, "text": "", "info": "", "art": ""}


class VpnTraffic(Base):
    __tablename__ = "vera_vpn_traffic"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    firewall_id: Mapped[int] = mapped_column(Integer)
    peer_id: Mapped[int] = mapped_column(Integer, index=True)
    bucket: Mapped[datetime] = mapped_column(DateTime(timezone=True), index=True)
    rx: Mapped[int] = mapped_column(BigInteger, default=0)
    tx: Mapped[int] = mapped_column(BigInteger, default=0)


def _aware(d: datetime | None) -> datetime | None:
    if d is not None and d.tzinfo is None:                     # SQLite gives naive UTC back
        return d.replace(tzinfo=timezone.utc)
    return d


def _iso(d) -> str | None:
    d = _aware(d)
    return d.isoformat() if d else None


# ------------------------------------------------------------------ sampler
class Recorder:
    def __init__(self, host, store):
        self.host, self.store = host, store
        self.last: dict[tuple[int, str], tuple[int, int]] = {}     # (firewall, public key) -> counters of the last sample
        self.next_prune = 0.0
        self.error: dict[int, str] = {}
        self.stop = threading.Event()

    def start(self) -> None:
        threading.Thread(target=self.run, name="vpn-history", daemon=True).start()

    def run(self) -> None:
        self.stop.wait(5)
        while not self.stop.is_set():
            try:
                self.sample_all()
            except Exception as e:  # noqa: BLE001 – never die
                core.log("Verlauf:", e)
            self.stop.wait(SAMPLE_EVERY)

    def sample_all(self) -> None:
        with session() as s:
            fws = [f.id for f in s.scalars(select(core.Firewall).where(core.Firewall.enabled.is_(True)))]
        for fid in fws:
            try:
                svc = self.host.service(fid)
            except LookupError:
                continue
            try:
                rows = svc.opn.show()
                self.sample(fid, rows)
                self.error.pop(fid, None)
            except Exception as e:  # noqa: BLE001 – firewall unreachable: try again next minute
                self.error[fid] = str(e)[:200]
            finally:
                try:
                    svc.close()
                except Exception:  # noqa: BLE001
                    pass
        try:
            self.refine()
        except Exception as e:  # noqa: BLE001
            core.log("Verlauf (Gründe):", e)
        if time.time() >= self.next_prune:
            self.prune()

    def sample(self, fid: int, rows: list, at: datetime | None = None) -> None:
        from wgcore.models import Peer
        t = at or now()
        info = {}
        for r in rows or []:
            if str(r.get("type", "peer")) != "peer":
                continue
            key = r.get("public-key") or r.get("public_key") or ""
            if not key:
                continue
            try:
                hs = int(r.get("latest-handshake") or r.get("latest_handshake") or 0)
            except (TypeError, ValueError):
                hs = 0
            ep = str(r.get("endpoint") or "")
            info[key] = (hs, int(r.get("transfer-rx") or 0), int(r.get("transfer-tx") or 0), "" if ep == "(none)" else ep)
        with self.store().session() as db:
            peers = {p.public_key: (p.id, p.name, p.owner) for p in db.scalars(select(Peer).where(Peer.firewall_id == fid))}
            for key, (hs, rx, tx, ep) in info.items():
                p = db.scalar(select(Peer).where(Peer.firewall_id == fid, Peer.public_key == key))
                if p:                                               # keep the live values of the WireGuard page current too
                    if hs:
                        p.last_handshake = datetime.fromtimestamp(hs, timezone.utc)
                    p.rx_bytes, p.tx_bytes = rx, tx
                    if ep:
                        p.remote_endpoint = ep[:128]
        bucket = datetime.fromtimestamp(int(t.timestamp()) // BUCKET * BUCKET, timezone.utc)
        with session() as s:
            open_ = {x.peer_id: x for x in s.scalars(select(VpnSession).where(VpnSession.firewall_id == fid, VpnSession.end.is_(None)))}
            for key, (hs, rx, tx, ep) in info.items():
                if key not in peers:
                    continue
                pid, name, owner = peers[key]
                prev = self.last.get((fid, key))
                self.last[(fid, key)] = (rx, tx)
                drx = drt = 0
                if prev:
                    drx = rx - prev[0] if rx >= prev[0] else rx     # counters reset (interface restarted)
                    drt = tx - prev[1] if tx >= prev[1] else tx
                hs_t = datetime.fromtimestamp(hs, timezone.utc) if hs else None
                active = bool(hs_t) and (t - hs_t).total_seconds() <= ACTIVE_WINDOW
                sess = open_.get(pid)
                if active and not sess:
                    sess = VpnSession(firewall_id=fid, peer_id=pid, peer_name=name, owner=owner, endpoint=ep[:128],
                                      start=min(hs_t, t), last_seen=t, rx=0, tx=0, last_traffic=t)
                    s.add(sess)
                    if prev and hs_t and prev != (rx, tx):          # traffic since the last sample belongs to it
                        sess.rx, sess.tx = drx, drt
                elif sess and active:
                    sess.last_seen, sess.rx, sess.tx = t, sess.rx + drx, sess.tx + drt
                    if drx or drt:
                        sess.last_traffic = t
                    sess.peer_name, sess.owner = name, owner
                    if ep:
                        sess.endpoint = ep[:128]
                elif sess and not active:
                    sess.rx, sess.tx = sess.rx + drx, sess.tx + drt
                    end = max(_aware(sess.start), hs_t or _aware(sess.last_seen))
                    sess.end = end
                    sess.end_reason, sess.end_final = end_reason(s, fid, pid, sess, t)
                if (drx or drt) and sess and sess.end is None:
                    sess.last_traffic = t
                if drx or drt:
                    tr = s.scalar(select(VpnTraffic).where(VpnTraffic.peer_id == pid, VpnTraffic.firewall_id == fid,
                                                           VpnTraffic.bucket == bucket))
                    if not tr:
                        tr = VpnTraffic(firewall_id=fid, peer_id=pid, bucket=bucket, rx=0, tx=0)
                        s.add(tr)
                    tr.rx, tr.tx = (tr.rx or 0) + drx, (tr.tx or 0) + drt

    def refine(self) -> None:
        """Provisional end reasons of computers with VERA-Connect: decide once their report is newer than the end."""
        cut = now() - timedelta(minutes=20)
        with session() as s:
            for x in s.scalars(select(VpnSession).where(VpnSession.end.is_not(None), VpnSession.end_final.is_(False),
                                                        VpnSession.end >= cut)):
                x.end_reason, x.end_final = end_reason(s, x.firewall_id, x.peer_id, x, now())
            for x in s.scalars(select(VpnSession).where(VpnSession.end.is_not(None), VpnSession.end_final.is_(False),
                                                        VpnSession.end < cut)):
                x.end_final = True

    def prune(self) -> None:
        self.next_prune = time.time() + 6 * 3600
        days = keep_days()
        cut = now() - timedelta(days=days)
        with session() as s:
            s.execute(delete(VpnTraffic).where(VpnTraffic.bucket < cut))
            s.execute(delete(VpnSession).where(VpnSession.end.is_not(None), VpnSession.end < cut))


def _client_for(s, fid: int, pid: int):
    import clients
    return s.scalar(select(clients.Client).where(clients.Client.firewall_id == fid, clients.Client.peer_id == pid))


def _vc_state(c) -> tuple[str, datetime | None]:
    """State of the VERA tunnel as the computer reported it last, and when."""
    rep = c.report or {}
    st = next((x.get("state") for x in rep.get("tunnels") or [] if x.get("source") == "vera"), None)
    if st is None:
        st = {"user_off": "off", "up": "up", "down": "down"}.get(rep.get("tunnel_state"), rep.get("tunnel_state") or "")
    on = next((x.get("on") for x in rep.get("tunnels") or [] if x.get("source") == "vera"), not rep.get("user_off"))
    if not on:
        st = "off"
    return st, _aware(c.last_seen)


def _keepalive(fid: int, pid: int) -> int:
    from wgcore.models import Peer
    if not STORE:
        return 0
    with STORE().session() as db:
        p = db.get(Peer, pid)
        return int(p.keepalive or 0) if p and p.firewall_id == fid else 0


def end_reason(s, fid: int, pid: int, sess: VpnSession, t: datetime) -> tuple[str, bool]:
    """(reason code, final) for a session that just ended."""
    end = _aware(sess.end) or t
    c = _client_for(s, fid, pid)
    if c:
        st, seen = _vc_state(c)
        if not seen or (t - seen).total_seconds() > 900:
            return "silent", (t - end).total_seconds() > 900
        final = seen > end
        code = {"off": "user_off", "user_off": "user_off", "home": "home", "idle": "idle", "down": "failing", "missing": "failing",
                "connecting": "failing"}.get(st)
        if code:
            return code, final
        if not final:                                              # report still from before the end: decide later
            return ("lost" if _traffic_until_end(sess, end) else "no_traffic"), False
        return ("lost" if _traffic_until_end(sess, end) else "no_traffic"), True
    if _keepalive(fid, pid):
        return "gone", True
    return ("lost" if _traffic_until_end(sess, end) else "no_traffic"), True


def _traffic_until_end(sess: VpnSession, end: datetime) -> bool:
    lt = _aware(sess.last_traffic)
    return bool(lt) and (end - lt).total_seconds() <= ACTIVE_WINDOW * 0.8


def device_state(s, fid: int, pid: int, active: bool, last: dict | None, t: datetime) -> dict:
    """What the device does now – connected, idle, paused … – with the reason."""
    c = _client_for(s, fid, pid)
    if active:
        quiet = last and last.get("last_traffic") and (t - datetime.fromisoformat(last["last_traffic"])).total_seconds() > 300
        return {"code": "up", "text": "verbunden" + (", gerade kein Verkehr" if quiet else ""), "art": "ok",
                "info": "Frischer Handshake." + (" Seit über 5 Minuten fließen keine Daten (Keepalive hält die Verbindung)." if quiet else "")}
    if c:
        st, seen = _vc_state(c)
        if not seen or (t - seen).total_seconds() > 900:
            return reason_dict("silent")
        code = {"off": "user_off", "home": "home", "idle": "idle", "down": "failing", "missing": "failing", "connecting": "failing"}.get(st)
        if code:
            return reason_dict(code)
    if last and last.get("end_reason"):
        r = reason_dict(last["end_reason"])
        r["text"] = "getrennt – " + r["text"]
        return r
    return {"code": "off", "text": "nicht verbunden", "info": "", "art": ""}


def keep_days() -> int:
    import clients
    try:
        return max(7, min(3650, int(clients.setting("history_days", "180"))))
    except ValueError:
        return 180


# ------------------------------------------------------------------ evaluation
def _devices() -> dict[tuple[int, int], dict]:
    """(firewall, peer) -> name, owner, kind, VERA-Connect computer (hostname, user)."""
    import clients
    from wgcore.models import Peer
    out = {}
    with session() as s:
        fw = {f.id: f.name for f in s.scalars(select(core.Firewall))}
        comp = {(c.firewall_id, c.peer_id): (c.id, c.hostname, c.username) for c in s.scalars(select(clients.Client)) if c.peer_id}
    with STORE().session() as db:
        for p in db.scalars(select(Peer)):
            c = comp.get((p.firewall_id, p.id))
            out[(p.firewall_id, p.id)] = {"firewall_id": p.firewall_id, "peer_id": p.id, "name": p.name, "owner": p.owner,
                                          "kind": p.kind, "firewall": fw.get(p.firewall_id, ""), "address": p.tunnel_address,
                                          "client_id": c[0] if c else None, "hostname": c[1] if c else "", "user": c[2] if c else ""}
    return out


def _sess_dict(x: VpnSession, dev: dict, t: datetime) -> dict:
    start, end = _aware(x.start), _aware(x.end)
    stop = end or _aware(x.last_seen) or t
    d = dev.get((x.firewall_id, x.peer_id)) or {}
    return {"id": x.id, "firewall_id": x.firewall_id, "peer_id": x.peer_id, "name": d.get("name") or x.peer_name,
            "owner": d.get("owner") or x.owner, "hostname": d.get("hostname", ""), "user": d.get("user", ""),
            "firewall": d.get("firewall", ""), "endpoint": x.endpoint, "start": _iso(start), "end": _iso(end),
            "active": end is None, "duration": int((stop - start).total_seconds()), "rx": x.rx or 0, "tx": x.tx or 0,
            "last_traffic": _iso(x.last_traffic), "end_reason": x.end_reason or "", "end_final": bool(x.end_final),
            "reason": reason_dict(x.end_reason) if x.end_reason else None}


def build_router(host) -> APIRouter:
    r = APIRouter(prefix="/api/history")
    read, admin = host.role("read"), host.role("admin")

    @r.get("/overview")
    def overview(hours: int = 24, u=Depends(read)):
        hours = max(1, min(hours, 24 * 400))
        t = now()
        since = t - timedelta(hours=hours)
        step = 300 if hours <= 24 else 3600 if hours <= 24 * 8 else 86400
        dev = _devices()
        with session() as s:
            rows = s.scalars(select(VpnSession).where((VpnSession.end.is_(None)) | (VpnSession.end >= since))
                             .order_by(VpnSession.start)).all()
            sessions = [_sess_dict(x, dev, t) for x in rows if _aware(x.start) <= t]
            traffic = s.scalars(select(VpnTraffic).where(VpnTraffic.bucket >= since)).all()
        n = int(hours * 3600 // step) + 1
        t0 = int(since.timestamp()) // step * step
        series = [{"t": datetime.fromtimestamp(t0 + i * step, timezone.utc).isoformat(), "rx": 0, "tx": 0, "active": 0} for i in range(n + 1)]
        for tr in traffic:
            i = (int(_aware(tr.bucket).timestamp()) - t0) // step
            if 0 <= i < len(series):
                series[i]["rx"] += tr.rx or 0
                series[i]["tx"] += tr.tx or 0
        seen: list[set] = [set() for _ in series]                   # connected devices per step (each device once)
        for x in sessions:
            a = int(datetime.fromisoformat(x["start"]).timestamp())
            b = int(datetime.fromisoformat(x["end"]).timestamp()) if x["end"] else int(t.timestamp())
            for i in range(max(0, (a - t0) // step), min(len(series), (b - t0) // step + 1)):
                seen[i].add((x["firewall_id"], x["peer_id"]))
        for i, d_ in enumerate(seen):
            series[i]["active"] = len(d_)
        used = {(x["firewall_id"], x["peer_id"]) for x in sessions}
        with session() as s:
            states = {k: device_state(s, k[0], k[1], any(x["active"] for x in sessions if (x["firewall_id"], x["peer_id"]) == k),
                                      next((x for x in reversed(sessions) if (x["firewall_id"], x["peer_id"]) == k), None), t)
                      for k in used}
        devices = sorted((dict(d, rx=sum(x["rx"] for x in sessions if (x["firewall_id"], x["peer_id"]) == k),
                               tx=sum(x["tx"] for x in sessions if (x["firewall_id"], x["peer_id"]) == k),
                               active=any(x["active"] for x in sessions if (x["firewall_id"], x["peer_id"]) == k),
                               state=states.get(k))
                          for k, d in dev.items() if k in used), key=lambda d: (not d["active"], d["name"].lower()))
        return {"from": since.isoformat(), "to": t.isoformat(), "step": step, "series": series, "sessions": sessions, "devices": devices,
                "totals": {"sessions": len(sessions), "devices": len(used), "rx": sum(x["rx"] for x in sessions),
                           "tx": sum(x["tx"] for x in sessions), "active_now": sum(1 for x in sessions if x["active"])},
                "errors": {str(k): v for k, v in RECORDER.error.items()} if RECORDER else {}, "keep_days": keep_days(),
                "sample_every": SAMPLE_EVERY, "reasons": {k: reason_dict(k) for k in REASONS}}

    @r.get("/device")
    def device(fw: int, peer: int, days: int = 90, u=Depends(read)):
        dev = _devices()
        d = dev.get((fw, peer))
        if not d:
            raise HTTPException(404, "Zugang unbekannt")
        t = now()
        since = t - timedelta(days=max(1, min(days, 3650)))
        with session() as s:
            rows = s.scalars(select(VpnSession).where(VpnSession.firewall_id == fw, VpnSession.peer_id == peer)
                             .order_by(VpnSession.start.desc())).all()
            traffic = s.scalars(select(VpnTraffic).where(VpnTraffic.firewall_id == fw, VpnTraffic.peer_id == peer,
                                                         VpnTraffic.bucket >= since)).all()
        sessions = [_sess_dict(x, dev, t) for x in rows]
        with session() as s:
            d = dict(d, state=device_state(s, fw, peer, bool(sessions and sessions[0]["active"]), sessions[0] if sessions else None, t),
                     keepalive=_keepalive(fw, peer))
        per_day: dict[str, dict] = {}
        for tr in traffic:
            k = _aware(tr.bucket).astimezone().strftime("%Y-%m-%d")
            e = per_day.setdefault(k, {"day": k, "rx": 0, "tx": 0, "seconds": 0})
            e["rx"] += tr.rx or 0
            e["tx"] += tr.tx or 0
        for x in sessions:
            k = datetime.fromisoformat(x["start"]).astimezone().strftime("%Y-%m-%d")
            if k in per_day or datetime.fromisoformat(x["start"]) >= since:
                per_day.setdefault(k, {"day": k, "rx": 0, "tx": 0, "seconds": 0})["seconds"] += x["duration"]
        return {"device": d, "sessions": sessions, "days": sorted(per_day.values(), key=lambda e: e["day"]),
                "totals": {"sessions": len(sessions), "rx": sum(x["rx"] for x in sessions), "tx": sum(x["tx"] for x in sessions),
                           "seconds": sum(x["duration"] for x in sessions),
                           "first": sessions[-1]["start"] if sessions else None, "last": sessions[0]["start"] if sessions else None}}

    @r.put("/settings")
    def settings(days: int, u=Depends(admin)):
        import clients
        clients.set_setting("history_days", str(max(7, min(3650, int(days)))))
        host.audit(u, "Verlauf: Aufbewahrung geändert", f"{keep_days()} Tage")
        return {"keep_days": keep_days()}

    return r


RECORDER: Recorder | None = None
STORE = None


def start(host, store) -> None:
    global RECORDER, STORE
    STORE = store
    if os.environ.get("VERA_HISTORY", "1") == "0":
        return
    RECORDER = Recorder(host, store)
    RECORDER.start()
