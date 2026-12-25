from __future__ import annotations

import os
import sys
import time
import struct
import random
import asyncio
import hashlib
import argparse
import logging
import logging.handlers
import socket as _socket
import threading

from collections import deque
from typing import Dict, List, Optional, Set, Tuple

from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

if __name__ == '__main__' and (__package__ is None or __package__ == ''):
    _repo_root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    if _repo_root not in sys.path:
        sys.path.insert(0, _repo_root)
    __package__ = 'proxy'

try:
    from src.proxy.utils import *
    from src.proxy.stats import stats
    from src.proxy.config import (
        proxy_config, parse_dc_ip_list, CFPROXY_DEFAULT_DOMAINS,
        normalize_cfproxy_worker_domains,
    )
    from src.proxy.bridge import MsgSplitter, CryptoCtx, do_fallback, bridge_ws_reencrypt
    from src.proxy.raw_websocket import RawWebSocket, WsHandshakeError, set_sock_opts
    from src.proxy.fake_tls import proxy_to_masking_domain, verify_client_hello, build_server_hello, FakeTlsStream, TLS_RECORD_HANDSHAKE
    from src.proxy.balancer import balancer, DomainHealthTracker
    from src.proxy.pool import cf_worker_pool
    from src.proxy.cf_h2 import CfH2Pool
except ImportError:
    from proxy.utils import *
    from proxy.stats import stats
    from proxy.config import (
        proxy_config, parse_dc_ip_list, CFPROXY_DEFAULT_DOMAINS,
        normalize_cfproxy_worker_domains,
    )
    from proxy.bridge import MsgSplitter, CryptoCtx, do_fallback, bridge_ws_reencrypt
    from proxy.raw_websocket import RawWebSocket, WsHandshakeError, set_sock_opts
    from proxy.fake_tls import proxy_to_masking_domain, verify_client_hello, build_server_hello, FakeTlsStream, TLS_RECORD_HANDSHAKE
    from proxy.balancer import balancer, DomainHealthTracker
    from proxy.pool import cf_worker_pool
    from proxy.cf_h2 import CfH2Pool


log = logging.getLogger('tg-mtproto-proxy')

DC_FAIL_COOLDOWN = 30.0
WS_FAIL_TIMEOUT = 2.0
WS_BLACKLIST_TTL = 300.0
ws_blacklist: Set[str] = set()
ws_blacklist_until: Dict[str, float] = {}
dc_fail_until: Dict[str, float] = {}
_h2_pool = None


def _try_handshake(handshake: bytes, secret: bytes) -> Optional[Tuple[int, bool, bytes, bytes]]:
    dec_prekey_and_iv = handshake[SKIP_LEN:SKIP_LEN + PREKEY_LEN + IV_LEN]
    dec_prekey = dec_prekey_and_iv[:PREKEY_LEN]
    dec_iv = dec_prekey_and_iv[PREKEY_LEN:]

    dec_key = hashlib.sha256(dec_prekey + secret).digest()

    dec_iv_int = int.from_bytes(dec_iv, 'big')
    decryptor = Cipher(
        algorithms.AES(dec_key), modes.CTR(dec_iv_int.to_bytes(16, 'big'))
    ).encryptor()
    decrypted = decryptor.update(handshake)

    proto_tag = decrypted[PROTO_TAG_POS:PROTO_TAG_POS + 4]
    if proto_tag not in (PROTO_TAG_ABRIDGED, PROTO_TAG_INTERMEDIATE,
                         PROTO_TAG_SECURE):
        return None

    dc_idx = int.from_bytes(
        decrypted[DC_IDX_POS:DC_IDX_POS + 2], 'little', signed=True)

    dc_id = abs(dc_idx)
    is_media = dc_idx < 0

    return dc_id, is_media, proto_tag, dec_prekey_and_iv


def _generate_relay_init(proto_tag: bytes, dc_idx: int) -> bytes:
    while True:
        rnd = bytearray(os.urandom(HANDSHAKE_LEN))
        if rnd[0] in RESERVED_FIRST_BYTES:
            continue
        if bytes(rnd[:4]) in RESERVED_STARTS:
            continue
        if rnd[4:8] == RESERVED_CONTINUE:
            continue
        break

    rnd_bytes = bytes(rnd)

    enc_key = rnd_bytes[SKIP_LEN:SKIP_LEN + PREKEY_LEN]
    enc_iv = rnd_bytes[SKIP_LEN + PREKEY_LEN:SKIP_LEN + PREKEY_LEN + IV_LEN]

    encryptor = Cipher(
        algorithms.AES(enc_key), modes.CTR(enc_iv)
    ).encryptor()

    dc_bytes = struct.pack('<h', dc_idx)
    tail_plain = proto_tag + dc_bytes + os.urandom(2)

    encrypted_full = encryptor.update(rnd_bytes)
    keystream_tail = bytes(
        encrypted_full[i] ^ rnd_bytes[i] for i in range(56, 64))
    encrypted_tail = bytes(
        tail_plain[i] ^ keystream_tail[i] for i in range(8))

    result = bytearray(rnd_bytes)
    result[PROTO_TAG_POS:HANDSHAKE_LEN] = encrypted_tail
    return bytes(result)


def _ws_domains(dc: int, is_media) -> List[str]:
    if is_media is None or is_media:
        return [f'kws{dc}-1.web.telegram.org', f'kws{dc}.web.telegram.org']
    return [f'kws{dc}.web.telegram.org', f'kws{dc}-1.web.telegram.org']

class _WsPool:
    WS_POOL_MAX_AGE = 120.0
    # Idle-соединения нельзя держать вечно: `get()` чистит их только когда
    # приходит новый клиент, а без трафика протухшие сокеты жили в пуле до
    # остановки прокси. Фоновый сборщик закрывает их по возрасту.
    REAP_INTERVAL = 30.0

    def __init__(self):
        self._idle: Dict[Tuple[int, bool], deque] = {}
        self._refilling: Dict[Tuple[int, bool], asyncio.Task] = {}
        # Сильные ссылки на служебные задачи: event loop держит задачи только
        # слабо, и create_task() без ссылки мог быть собран GC вместе с
        # недоделанным соединением.
        self._tasks: Set[asyncio.Task] = set()
        self.health = DomainHealthTracker('direct-ws')

    def _spawn(self, coro) -> Optional[asyncio.Task]:
        try:
            task = asyncio.create_task(coro)
        except RuntimeError:
            # loop уже закрыт — корутину не запускаем
            close = getattr(coro, 'close', None)
            if close is not None:
                close()
            return None
        self._tasks.add(task)
        task.add_done_callback(self._task_done)
        return task

    def _task_done(self, task: asyncio.Task) -> None:
        self._tasks.discard(task)
        if task.cancelled():
            return
        try:
            task.exception()
        except Exception:
            pass

    async def get(self, dc: int, is_media: bool,
                  target_ip: str, domains: List[str]
                  ) -> Optional[RawWebSocket]:
        key = (dc, is_media)
        now = time.monotonic()

        bucket = self._idle.get(key)
        if bucket is None:
            bucket = deque()
            self._idle[key] = bucket
        while bucket:
            ws, created = bucket.popleft()
            age = now - created
            if self._is_stale(ws, created, now):
                # abort() возвращает сокет и буферы сразу, без ожидания
                ws.abort()
                continue
            stats.pool_hits += 1
            log.debug("WS pool hit DC%d%s (age=%.1fs, left=%d)",
                      dc, 'm' if is_media else '', age, len(bucket))
            self._schedule_refill(key, target_ip, domains)
            return ws

        stats.pool_misses += 1
        self._schedule_refill(key, target_ip, domains)
        return None

    def _is_stale(self, ws, created: float, now: float) -> bool:
        return (now - created > self.WS_POOL_MAX_AGE or ws._closed
                or ws.writer.transport.is_closing()
                or ws.reader.at_eof()
                or ws.reader.exception() is not None)

    def available_domains(self, domains: List[str]) -> List[str]:
        ordered = self.health.order(domains)
        healthy = [d for d in ordered if self.health.is_available(d)]
        return healthy or ordered[:2]

    def _schedule_refill(self, key, target_ip, domains):
        existing = self._refilling.get(key)
        if existing is not None and not existing.done():
            return
        self._refilling.pop(key, None)
        task = self._spawn(self._refill(key, target_ip, domains))
        if task is not None:
            self._refilling[key] = task

    async def _refill(self, key, target_ip, domains):
        dc, is_media = key
        try:
            bucket = self._idle.setdefault(key, deque())
            needed = proxy_config.pool_size - len(bucket)
            if needed <= 0:
                return
            tasks = [asyncio.create_task(
                self._connect_one(target_ip, domains))
                for _ in range(needed)]
            for t in tasks:
                try:
                    ws = await t
                except asyncio.CancelledError:
                    raise
                except Exception:
                    ws = None
                if ws is None:
                    continue
                # Пул могли сбросить/пересоздать, пока шло подключение —
                # в этом случае соединение уже никому не принадлежит.
                if self._idle.get(key) is not bucket or ws._closed:
                    ws.abort()
                    continue
                bucket.append((ws, time.monotonic()))
            log.debug("WS pool refilled DC%d%s: %d ready",
                      dc, 'm' if is_media else '', len(bucket))
        finally:
            if self._refilling.get(key) is asyncio.current_task():
                self._refilling.pop(key, None)

    async def _connect_one(self, target_ip, domains) -> Optional[RawWebSocket]:
        async def _try(domain, fronted=False):
            try:
                # Меняем sprinthost.ru на web.telegram.org!
                sni_domain = "web.telegram.org" if fronted else None
                async with _ws_connect_gate():
                    ws = await RawWebSocket.connect(
                        target_ip, domain, timeout=7 if fronted else 8,
                        sni=sni_domain)
                self.health.report_success(domain)
                return ws
            except WsHandshakeError as exc:
                self.health.report_failure(domain, exc)
                if exc.is_redirect:
                    raise
                return None
            except Exception as exc:
                self.health.report_failure(domain, exc)
                return None

        if not domains:
            return None

        candidate_domains = self.available_domains(domains)
        tasks = {asyncio.create_task(_try(d)) for d in candidate_domains}
        pending = set(tasks)
        try:
            while pending:
                done, pending = await asyncio.wait(pending, return_when=asyncio.FIRST_COMPLETED)
                for t in done:
                    try:
                        result = t.result()
                    except Exception:
                        continue
                    if result is not None:
                        return result
            return None
        finally:
            for t in tasks:
                if not t.done():
                    t.cancel()
            if tasks:
                await asyncio.gather(*tasks, return_exceptions=True)
    @staticmethod
    async def _quiet_close(ws):
        try:
            await ws.close()
        except Exception:
            pass

    def _reap_now(self) -> None:
        now = time.monotonic()
        for key, bucket in list(self._idle.items()):
            alive = deque()
            for ws, created in bucket:
                if self._is_stale(ws, created, now):
                    ws.abort()
                else:
                    alive.append((ws, created))
            # лишние сверх актуального pool_size (например, его уменьшили)
            while len(alive) > max(0, proxy_config.pool_size):
                ws, _ = alive.pop()
                ws.abort()
            if alive:
                self._idle[key] = alive
            else:
                self._idle.pop(key, None)

    async def reap(self):
        while True:
            await asyncio.sleep(self.REAP_INTERVAL)
            try:
                self._reap_now()
            except Exception:
                log.debug("WS pool reap failed", exc_info=True)

    async def warmup(self, dc_redirects: Dict[int, Optional[str]]):
        for dc, target_ip in dc_redirects.items():
            if target_ip is None:
                continue
            for is_media in (False, True):
                domains = _ws_domains(dc, is_media)
                self._schedule_refill((dc, is_media), target_ip, domains)
        log.info("WS pool warmup started for %d DC(s)", len(dc_redirects))

    def reset(self):
        """Сбросить пул и ЗАКРЫТЬ все idle-соединения.

        Раньше здесь был просто clear(): сокеты (ssl-транспорты) оставались
        жить до сборщика мусора, а при каждом старте/останове прокси
        (перезапуск, пробуждение ПК) память процесса росла.
        """
        for bucket in self._idle.values():
            for ws, _created in bucket:
                ws.abort()
        self._idle.clear()
        self._refilling.clear()
        self.health.reset()

    async def aclose(self):
        self.reset()
        tasks = [t for t in self._tasks if not t.done()]
        for t in tasks:
            t.cancel()
        if tasks:
            await asyncio.gather(*tasks, return_exceptions=True)
        self._tasks.clear()

_ws_pool = _WsPool()

# Прямые WS-хендшейки к Telegram нельзя гонять параллельно: на один IP
# одновременно уходили kws* от всех клиентов + рефилл пула, и часть из них
# висела до timeout, уходя в CF. Семафор создаём лениво под текущий loop —
# прокси перезапускается в новом event loop, а старый семафор уже чужой.
_direct_ws_sem = None
_direct_ws_sem_loop = None


def _ws_connect_gate():
    global _direct_ws_sem, _direct_ws_sem_loop
    loop = asyncio.get_running_loop()
    if _direct_ws_sem is None or _direct_ws_sem_loop is not loop:
        _direct_ws_sem = asyncio.Semaphore(1)
        _direct_ws_sem_loop = loop
    return _direct_ws_sem


async def _handle_client(reader, writer, secret: bytes):
    stats.connections_total += 1
    stats.connections_active += 1
    peer = writer.get_extra_info('peername')
    label = f"{peer[0]}:{peer[1]}" if peer else "?"

    set_sock_opts(writer.transport, proxy_config.buffer_size)

    tls_stream = None
    masking = proxy_config.fake_tls_domain

    try:
        if proxy_config.proxy_protocol:
            try:
                pp_line = await asyncio.wait_for(
                    reader.readline(), timeout=10)
            except asyncio.IncompleteReadError:
                log.debug("[%s] disconnected during PROXY header", label)
                return
            pp_text = pp_line.decode('ascii', errors='replace').strip()
            if pp_text.startswith('PROXY '):
                parts = pp_text.split()
                if len(parts) >= 6:
                    label = f"{parts[2]}:{parts[4]}"
                log.debug("[%s] PROXY protocol: %s", label, pp_text)
            else:
                log.debug("[%s] expected PROXY header, got: %r", label,
                          pp_text[:60])

        try:
            first_byte = await asyncio.wait_for(
                reader.readexactly(1), timeout=10)
        except asyncio.IncompleteReadError:
            log.debug("[%s] client disconnected before handshake", label)
            return

        if first_byte[0] == TLS_RECORD_HANDSHAKE and masking:
            try:
                hdr_rest = await asyncio.wait_for(
                    reader.readexactly(4), timeout=10)
            except asyncio.IncompleteReadError:
                log.debug("[%s] incomplete TLS record header", label)
                return

            tls_header = first_byte + hdr_rest
            record_len = struct.unpack('>H', tls_header[3:5])[0]

            try:
                record_body = await asyncio.wait_for(
                    reader.readexactly(record_len), timeout=10)
            except asyncio.IncompleteReadError:
                log.debug("[%s] incomplete TLS record body", label)
                return

            client_hello = tls_header + record_body

            tls_result = verify_client_hello(client_hello, secret)

            if tls_result is None:
                log.debug("[%s] Fake TLS verify failed (size=%d rec=%d) "
                          "-> masking",
                          label, len(client_hello), record_len)
                await proxy_to_masking_domain(
                    reader, writer, client_hello, masking, label)
                return

            client_random, session_id, ts = tls_result
            log.debug("[%s] Fake TLS handshake ok (ts=%d)", label, ts)

            server_hello = build_server_hello(secret, client_random, session_id)
            writer.write(server_hello)
            await writer.drain()

            tls_stream = FakeTlsStream(reader, writer)

            try:
                handshake = await asyncio.wait_for(
                    tls_stream.readexactly(HANDSHAKE_LEN), timeout=10)
            except asyncio.IncompleteReadError:
                log.debug("[%s] incomplete obfs2 init inside TLS", label)
                return
        elif masking:
            log.debug("[%s] non-TLS byte 0x%02X -> HTTP redirect", label,
                      first_byte[0])
            redirect = (
                f"HTTP/1.1 301 Moved Permanently\r\n"
                f"Location: https://{masking}/\r\n"
                f"Content-Length: 0\r\n"
                f"Connection: close\r\n\r\n"
            ).encode()
            writer.write(redirect)
            await writer.drain()
            return
        else:
            try:
                rest = await asyncio.wait_for(
                    reader.readexactly(HANDSHAKE_LEN - 1), timeout=10)
            except asyncio.IncompleteReadError:
                log.debug("[%s] client disconnected before handshake", label)
                return
            handshake = first_byte + rest

        result = _try_handshake(handshake, secret)
        if result is None:
            stats.connections_bad += 1
            log.debug("[%s] bad handshake (wrong secret or proto)", label)
            try:
                # Дочитываем остаток «в никуда», чтобы клиент не получил RST,
                # но с жёстким лимитом: без него соединение с мусором на входе
                # жило вечно и держало буферы reader'а (утечка при скане порта).
                drain_src = tls_stream or reader
                drained = 0
                while drained < 65536:
                    chunk = await asyncio.wait_for(drain_src.read(4096),
                                                   timeout=1.0)
                    if not chunk:
                        break
                    drained += len(chunk)
            except Exception:
                pass
            return

        clt_reader = tls_stream or reader
        clt_writer = tls_stream or writer

        dc, is_media, proto_tag, client_dec_prekey_iv = result

        if proto_tag == PROTO_TAG_ABRIDGED:
            proto_int = PROTO_ABRIDGED_INT
        elif proto_tag == PROTO_TAG_INTERMEDIATE:
            proto_int = PROTO_INTERMEDIATE_INT
        else:
            proto_int = PROTO_PADDED_INTERMEDIATE_INT

        dc_idx = -dc if is_media else dc

        log.debug("[%s] handshake ok: DC%d%s proto=0x%08X",
                  label, dc, ' media' if is_media else '', proto_int)

        relay_init = _generate_relay_init(proto_tag, dc_idx)

        clt_dec_prekey = client_dec_prekey_iv[:PREKEY_LEN]
        clt_dec_iv = client_dec_prekey_iv[PREKEY_LEN:]
        clt_dec_key = hashlib.sha256(clt_dec_prekey + secret).digest()

        clt_enc_prekey_iv = client_dec_prekey_iv[::-1]
        clt_enc_key = hashlib.sha256(
            clt_enc_prekey_iv[:PREKEY_LEN] + secret).digest()
        clt_enc_iv = clt_enc_prekey_iv[PREKEY_LEN:]

        clt_decryptor = Cipher(
            algorithms.AES(clt_dec_key), modes.CTR(clt_dec_iv)
        ).encryptor()
        clt_encryptor = Cipher(
            algorithms.AES(clt_enc_key), modes.CTR(clt_enc_iv)
        ).encryptor()

        clt_decryptor.update(ZERO_64)

        relay_enc_key = relay_init[SKIP_LEN:SKIP_LEN + PREKEY_LEN]
        relay_enc_iv = relay_init[SKIP_LEN + PREKEY_LEN:
                                  SKIP_LEN + PREKEY_LEN + IV_LEN]

        relay_dec_prekey_iv = relay_init[SKIP_LEN:
                                         SKIP_LEN + PREKEY_LEN + IV_LEN][::-1]
        relay_dec_key = relay_dec_prekey_iv[:KEY_LEN]
        relay_dec_iv = relay_dec_prekey_iv[KEY_LEN:]

        tg_encryptor = Cipher(
            algorithms.AES(relay_enc_key), modes.CTR(relay_enc_iv)
        ).encryptor()
        tg_decryptor = Cipher(
            algorithms.AES(relay_dec_key), modes.CTR(relay_dec_iv)
        ).encryptor()
        
        tg_encryptor.update(ZERO_64)

        ctx = CryptoCtx(clt_decryptor, clt_encryptor, tg_encryptor, tg_decryptor)

        dc_key = f'{dc}{"m" if is_media else ""}'
        media_tag = " media" if is_media else ""

        now = time.monotonic()
        if dc_key in ws_blacklist and now >= ws_blacklist_until.get(dc_key, 0):
            ws_blacklist.discard(dc_key)
            ws_blacklist_until.pop(dc_key, None)

        async def _run_fallback():
            splitter_fb = None
            try:
                splitter_fb = MsgSplitter(proto_int)
            except Exception:
                pass
            return await do_fallback(
                clt_reader, clt_writer, relay_init, label,
                dc, proxy_config.force_test_dc, is_media, media_tag,
                ctx, splitter=splitter_fb,
                h2_pool=_h2_pool, proto_tag=proto_tag)

        if dc not in proxy_config.dc_redirects or dc_key in ws_blacklist:
            if dc not in proxy_config.dc_redirects:
                log.info("[%s] DC%d not in config -> fallback",
                         label, dc)
            else:
                log.info("[%s] DC%d%s WS blacklisted -> fallback",
                         label, dc, media_tag)
            ok = await _run_fallback()
            if not ok:
                log.warning("[%s] DC%d%s no fallback available",
                            label, dc, media_tag)
            return

        fail_until = dc_fail_until.get(dc_key, 0)
        ws_timeout = WS_FAIL_TIMEOUT if now < fail_until else 10.0

        domains = _ws_pool.available_domains(_ws_domains(dc, is_media))
        target = proxy_config.dc_redirects[dc]
        ws = None
        ws_domain = None
        ws_failed_redirect = False
        all_redirects = True

        ws = await _ws_pool.get(dc, is_media, target, domains)
        if ws:
            log.info("[%s] DC%d%s -> pool hit via %s",
                     label, dc, media_tag, target)
        else:
            async def _try_domain(domain):
                url = f'wss://{domain}/apiws'
                log.info("[%s] DC%d%s -> %s via %s", label, dc, media_tag, url, target)
                started = time.monotonic()
                try:
                    async with _ws_connect_gate():
                        ws = await RawWebSocket.connect(
                            target, domain, timeout=ws_timeout)
                    _ws_pool.health.report_success(
                        domain, time.monotonic() - started)
                    return ('ok', ws, domain)
                except WsHandshakeError as exc:
                    _ws_pool.health.report_failure(domain, exc)
                    return ('redirect' if exc.is_redirect else 'error', exc, domain)
                except Exception as exc:
                    _ws_pool.health.report_failure(domain, exc)
                    return ('error', exc, domain)
            tasks = [asyncio.create_task(_try_domain(d)) for d in domains]
            pending = set(tasks)
            try:
                while pending and ws is None:
                    done, pending = await asyncio.wait(
                        pending, timeout=0.25,
                        return_when=asyncio.FIRST_COMPLETED)
                    if writer.transport.is_closing() or reader.at_eof():
                        log.debug("[%s] client closed while connecting to WS",
                                  label)
                        return
                    if not done:
                        continue
                    for t in done:
                        try:
                            status, result, domain = t.result()
                        except asyncio.CancelledError:
                            raise
                        except Exception as exc:
                            stats.ws_errors += 1
                            all_redirects = False
                            log.warning("[%s] DC%d%s WS connect failed: %s",
                                        label, dc, media_tag, exc)
                            continue
                        if status == 'ok':
                            ws = result
                            ws_domain = domain
                            all_redirects = False
                            break
                        stats.ws_errors += 1
                        if status == 'redirect':
                            ws_failed_redirect = True
                            log.warning("[%s] DC%d%s got %d from %s -> %s",
                                        label, dc, media_tag,
                                        result.status_code, domain,
                                        result.location or '?')
                        else:
                            all_redirects = False
                            if isinstance(result, WsHandshakeError):
                                log.warning("[%s] DC%d%s WS handshake: %s",
                                            label, dc, media_tag,
                                            result.status_line)
                            else:
                                log.warning("[%s] DC%d%s WS connect failed: %s",
                                            label, dc, media_tag, result)
            finally:
                # Проигравшие задачи отменяем И дожидаемся: их RawWebSocket.connect
                # при отмене закрывает свой транспорт, иначе сокет с TLS-буферами
                # висел до GC (накопление памяти при каждом переподключении).
                for t in tasks:
                    if not t.done():
                        t.cancel()
                await asyncio.gather(*tasks, return_exceptions=True)

        if ws is None:
            if ws_failed_redirect and all_redirects:
                ws_blacklist.add(dc_key)
                ws_blacklist_until[dc_key] = time.monotonic() + WS_BLACKLIST_TTL
                log.warning("[%s] DC%d%s blacklisted for WS for %.0fs (all 302)",
                            label, dc, media_tag, WS_BLACKLIST_TTL)
            elif ws_failed_redirect:
                dc_fail_until[dc_key] = time.monotonic() + DC_FAIL_COOLDOWN
            else:
                dc_fail_until[dc_key] = time.monotonic() + DC_FAIL_COOLDOWN
                log.info("[%s] DC%d%s WS cooldown for %ds",
                         label, dc, media_tag, int(DC_FAIL_COOLDOWN))

            ok = await _run_fallback()
            if ok:
                log.info("[%s] DC%d%s fallback closed",
                         label, dc, media_tag)
            return

        dc_fail_until.pop(dc_key, None)
        stats.connections_ws += 1

        splitter = None
        try:
            splitter = MsgSplitter(proto_int)
            log.debug("[%s] MsgSplitter activated for proto 0x%08X",
                      label, proto_int)
        except Exception:
            pass

        # Соединение из пула может оказаться уже закрытым Telegram'ом: тогда
        # ws.send() бросит исключение. Если до первого ответа не было
        # передано ни одного байта клиента, пробуем запасной маршрут вместо
        # того, чтобы сразу оборвать клиента.
        try:
            try:
                await ws.send(relay_init)
            except Exception as exc:
                stats.connections_ws = max(0, stats.connections_ws - 1)
                dc_fail_until[dc_key] = time.monotonic() + DC_FAIL_COOLDOWN
                if ws_domain:
                    _ws_pool.health.report_failure(ws_domain, exc)
                log.warning("[%s] DC%d%s WS init failed (%r) -> fallback",
                            label, dc, media_tag, exc)
                try:
                    await ws.close()
                except BaseException:
                    pass
                ok = await _run_fallback()
                if ok:
                    log.info("[%s] DC%d%s fallback closed",
                             label, dc, media_tag)
                return

            up_bytes, down_bytes, elapsed, close_reason = await bridge_ws_reencrypt(
                clt_reader, clt_writer, ws, label,
                dc=dc, is_media=is_media,
                ctx=ctx, splitter=splitter, close_client=False)
            if (up_bytes == 0 and down_bytes == 0
                    and close_reason.startswith('upstream')):
                stats.connections_ws = max(0, stats.connections_ws - 1)
                dc_fail_until[dc_key] = time.monotonic() + DC_FAIL_COOLDOWN
                if ws_domain:
                    _ws_pool.health.report_failure(
                        ws_domain, reason='empty_upstream',
                        base_cooldown=30.0)
                log.warning("[%s] DC%d%s WS closed before traffic (%s) -> fallback",
                            label, dc, media_tag, close_reason)
                ok = await _run_fallback()
                if ok:
                    log.info("[%s] DC%d%s fallback closed",
                             label, dc, media_tag)
        finally:
            try:
                await ws.close()
            except BaseException:
                pass

    except asyncio.TimeoutError:
        log.warning("[%s] timeout during handshake", label)
    except asyncio.IncompleteReadError:
        log.debug("[%s] client disconnected", label)
    except asyncio.CancelledError:
        log.debug("[%s] cancelled", label)
    except ConnectionResetError:
        log.debug("[%s] connection reset", label)
    except OSError as exc:
        if getattr(exc, 'winerror', None) == 1236:
            log.debug("[%s] connection aborted by local system", label)
        else:
            log.error("[%s] unexpected OS error: %s", label, exc)
    except Exception as exc:
        log.error("[%s] unexpected: %s", label, exc, exc_info=True)
    finally:
        stats.connections_active -= 1
        try:
            writer.close()
            # wait_closed БЕЗ таймаута при зависшем сокете держал бы
            # корутину _handle_client, её CryptoCtx (4 AES-контекста) и задачу
            # бесконечно — не путать с graceful-close активного клиента.
            await asyncio.wait_for(writer.wait_closed(), timeout=1.0)
        except BaseException:
            pass


_server_instance = None
_server_stop_event = None
_client_tasks: Set[asyncio.Task] = set()


async def _run(stop_event: Optional[asyncio.Event] = None):
    global _server_instance, _server_stop_event, _h2_pool
    _server_stop_event = stop_event

    _ws_pool.reset()
    cf_worker_pool.reset()
    ws_blacklist.clear()
    ws_blacklist_until.clear()
    dc_fail_until.clear()
    _client_tasks.clear()
    _h2_pool = CfH2Pool() if proxy_config.h2_enabled else None

    # Домены CF берём из встроенного списка, без фоновой загрузки с GitHub.
    if proxy_config.fallback_cfproxy:
        user_domains = getattr(proxy_config, 'cfproxy_user_domains', [])
        if user_domains:
            balancer.update_domains_list(user_domains, preferred=user_domains[0])
            proxy_config.active_cfproxy_domain = user_domains[0]
        else:
            preferred = getattr(proxy_config, 'active_cfproxy_domain', '') or ''
            if preferred not in CFPROXY_DEFAULT_DOMAINS:
                preferred = CFPROXY_DEFAULT_DOMAINS[0]
            balancer.update_domains_list(CFPROXY_DEFAULT_DOMAINS, preferred=preferred)
            proxy_config.active_cfproxy_domain = preferred
    secret_bytes = bytes.fromhex(proxy_config.secret)

    def client_cb(r, w):
        task = asyncio.create_task(_handle_client(r, w, secret_bytes))
        task._sakura_writer = w
        _client_tasks.add(task)
        task.add_done_callback(_client_tasks.discard)

    log.info(f"[DEBUG] _run: using port={proxy_config.port}, host={proxy_config.host}")
    try:
        server = await asyncio.start_server(client_cb, proxy_config.host, proxy_config.port)
        log.info(f"[DEBUG] _run: server started on {proxy_config.host}:{proxy_config.port}")
    except Exception as e:
        log.error(f"[DEBUG] _run: failed to start server: {e}")
        return
    _server_instance = server

    for sock in server.sockets:
        try:
            sock.setsockopt(_socket.IPPROTO_TCP, _socket.TCP_NODELAY, 1)
        except (OSError, AttributeError):
            pass

    link_host = get_link_host(proxy_config.host)
    ftls = proxy_config.fake_tls_domain
    dd_link = (f"tg://proxy?server={link_host}"
               f"&port={proxy_config.port}"
               f"&secret=dd{proxy_config.secret}")
    ee_link = ""
    if ftls:
        domain_hex = ftls.encode('ascii').hex()
        ee_link = (f"tg://proxy?server={link_host}"
                   f"&port={proxy_config.port}"
                   f"&secret=ee{proxy_config.secret}{domain_hex}")

    log.info("=" * 60)
    log.info("  Telegram MTProto WS Bridge Proxy")
    log.info("  Listening on   %s:%d", proxy_config.host, proxy_config.port)
    log.info("  Secret:        %s", proxy_config.secret)
    if ftls:
        log.info("  Fake TLS:      %s", ftls)
    log.info("  Target DC IPs:")
    for dc in sorted(proxy_config.dc_redirects.keys()):
        ip = proxy_config.dc_redirects.get(dc)
        log.info("    DC%d: %s", dc, ip)
    if proxy_config.fallback_cfproxy:
        prio = 'CF first' if proxy_config.fallback_cfproxy_priority else 'TCP first'
        user_domain = "user" if proxy_config.cfproxy_user_domains else "auto"
        log.info("  CF proxy:      enabled (%s | %s)", prio, user_domain)
        if proxy_config.cfproxy_worker_domains:
            log.info("  CF workers:    %d configured",
                     len(proxy_config.cfproxy_worker_domains))
        log.info("  H2 media:      %s", 'enabled' if _h2_pool else 'disabled')
    log.info("=" * 60)
    log.info("  Connect links:")
    if ftls:
        log.info("    ee (Fake TLS):        %s", ee_link)
    else:
        log.info("       (standard):        %s", proxy_config.secret)
        log.info("    dd (random padding):  %s", dd_link)
    log.info("=" * 60)

    async def log_stats():
        try:
            while True:
                await asyncio.sleep(60)
                bl = ', '.join(f'DC{k}' for k in sorted(ws_blacklist)) or 'none'
                log.info("stats: %s | ws_bl: %s | cf: %s | worker: %s",
                         stats.summary(), bl,
                         balancer.health.summary(),
                         cf_worker_pool.health_summary())
        except asyncio.CancelledError:
            raise

    log_stats_task = asyncio.create_task(log_stats())
    reap_task = asyncio.create_task(_ws_pool.reap())

    # Прогрев ТОЛЬКО не-media на redirected DC: раньше warmup() коннектили
    # (все DC) x (оба media) — idle-сокеты держат reader-буферы; недостающие
    # поднимутся лениво по первому get() (_schedule_refill уже есть).
    for dc, target_ip in proxy_config.dc_redirects.items():
        if target_ip is None:
            continue
        _ws_pool._schedule_refill((dc, False), target_ip,
                                  _ws_domains(dc, False))
    log.info("WS pool warmup (lazy: non-media only) scheduled")

    try:
        async with server:
            if stop_event:
                log.info(f"[DEBUG] stop_event present, setting up wait task")
                serve_task = asyncio.create_task(server.serve_forever())
                stop_task = asyncio.create_task(stop_event.wait())
                done, _ = await asyncio.wait(
                    (serve_task, stop_task),
                    return_when=asyncio.FIRST_COMPLETED,
                )
                if stop_task in done:
                    log.info(f"[DEBUG] stop_event triggered, closing server")
                    server.close()
                    # Закрываем клиентские транспорты ДО wait_closed: иначе
                    # wait_closed() ждёт connection_lost каждого активного
                    # соединения без таймаута, а Telegram держит сокеты открытыми
                    # → стоп висит секундами.
                    for task in list(_client_tasks):
                        w = getattr(task, '_sakura_writer', None)
                        if w is not None:
                            try:
                                w.transport.abort()
                            except Exception:
                                pass
                        if not task.done():
                            task.cancel()
                    _client_tasks.clear()
                    await server.wait_closed()
                    _ws_pool.reset()
                    if not serve_task.done():
                        serve_task.cancel()
                        try:
                            await serve_task
                        except asyncio.CancelledError:
                            pass
                else:
                    log.info(f"[DEBUG] serve_forever ended, cancelling stop_task")
                    stop_task.cancel()
                    try:
                        await stop_task
                    except asyncio.CancelledError:
                        pass
            else:
                await server.serve_forever()
    finally:
        log_stats_task.cancel()
        try:
            await log_stats_task
        except asyncio.CancelledError:
            pass
        reap_task.cancel()
        try:
            await reap_task
        except asyncio.CancelledError:
            pass
        # Пул: закрыть все idle WS и отменить/дождаться фоновых подключений.
        try:
            await _ws_pool.aclose()
        except Exception:
            log.debug("WS pool close failed", exc_info=True)
        try:
            await cf_worker_pool.close()
        except Exception:
            log.debug("CF worker pool close failed", exc_info=True)
        h2_pool = _h2_pool
        _h2_pool = None
        if h2_pool is not None:
            try:
                await h2_pool.close()
            except Exception:
                log.debug("H2 pool close failed", exc_info=True)
        # Задачи WS-пула (_refill/_connect_one) висят с таймаутами до 8с и без
        # отмены loop закрывается с «pending» → шум "Task was destroyed...".
        # Отменяем все прочие задачи и ждём их, чтобы шатдаун был чистым.
        cur = asyncio.current_task()
        pending = [t for t in asyncio.all_tasks()
                   if t is not cur and not t.done()]
        for t in pending:
            t.cancel()
        if pending:
            await asyncio.gather(*pending, return_exceptions=True)
    _server_instance = None


def run_proxy(stop_event: Optional[asyncio.Event] = None):
    asyncio.run(_run(stop_event))


def _cli_bool(value):
    text = str(value).strip().lower()
    if text in ('1', 'true', 'yes', 'on'):
        return True
    if text in ('0', 'false', 'no', 'off'):
        return False
    raise argparse.ArgumentTypeError(f'expected boolean value, got {value!r}')


def main():
    ap = argparse.ArgumentParser(
        description='Telegram MTProto WebSocket Bridge Proxy')
    ap.add_argument('--port', type=int, default=1443,
                    help='Listen port (default 1443)')
    ap.add_argument('--host', type=str, default='127.0.0.1',
                    help='Listen host (default 127.0.0.1)')
    ap.add_argument('--secret', type=str, default=None,
                    help='MTProto proxy secret (32 hex chars). '
                         'Auto-generated if not provided.')
    ap.add_argument('--dc-ip', metavar='DC:IP', action='append',
                    help='Target IP for a DC, e.g. --dc-ip 2:149.154.167.220')
    ap.add_argument('-v', '--verbose', action='store_true',
                    help='Debug logging')
    ap.add_argument('--log-file', type=str, default=None, metavar='PATH',
                    help='Log to file with rotation (default: stderr only)')
    ap.add_argument('--log-max-mb', type=float, default=5, metavar='MB',
                    help='Max log file size in MB before rotation (default 5)')
    ap.add_argument('--log-backups', type=int, default=0, metavar='N',
                    help='Number of rotated log files to keep (default 0)')
    ap.add_argument('--buf-kb', type=int, default=256, metavar='KB',
                    help='Socket send/recv buffer size in KB (default 256)')
    ap.add_argument('--pool-size', type=int, default=4, metavar='N',
                    help='WS connection pool size per DC (default 4, min 0)')
    ap.add_argument('--cfproxy-domain', type=str, default='',
                    metavar='DOMAIN',
                    help='User defined Cloudflare-proxied domain for WS fallback')
    ap.add_argument('--cfproxy-worker-domain', action='append', default=[],
                    metavar='DOMAIN',
                    help='Cloudflare Worker domain for WS fallback '
                         '(may be repeated)')
    ap.add_argument('--no-cfproxy', action='store_true',
                    help='Disable Cloudflare proxy fallback')
    ap.add_argument('--cfproxy-priority', type=_cli_bool, default=True,
                    metavar='BOOL',
                    help='Try cfproxy before tcp fallback (default: true)')
    ap.add_argument('--no-cfproxy-h2', action='store_true',
                    help='Disable HTTP/2 media delivery through Cloudflare')
    ap.add_argument('--fake-tls-domain', type=str, default='',
                    metavar='DOMAIN',
                    help='Enable Fake TLS (ee-secret) masking with the given '
                         'SNI domain, e.g. example.com')
    ap.add_argument('--proxy-protocol', action='store_true',
                    help='Accept PROXY protocol v1 header '
                         '(for use behind nginx/haproxy with proxy_protocol on)')
    args = ap.parse_args()

    if not args.dc_ip:
        args.dc_ip = ['2:149.154.167.220', '4:149.154.167.220']

    try:
        dc_redirects = parse_dc_ip_list(args.dc_ip)
    except ValueError as e:
        log.error(str(e))
        sys.exit(1)

    if args.secret:
        secret_hex = args.secret.strip()
        if len(secret_hex) != 32:
            log.error("Secret must be exactly 32 hex characters")
            sys.exit(1)
        try:
            bytes.fromhex(secret_hex)
        except ValueError:
            log.error("Secret must be valid hex")
            sys.exit(1)
    else:
        secret_hex = os.urandom(16).hex()
        log.info("Generated secret: %s", secret_hex)

    proxy_config.port = args.port
    proxy_config.host = args.host
    proxy_config.secret = secret_hex
    proxy_config.dc_redirects = dc_redirects
    proxy_config.buffer_size = max(4, args.buf_kb) * 1024
    proxy_config.pool_size = max(0, args.pool_size)
    proxy_config.fallback_cfproxy = not args.no_cfproxy
    proxy_config.fallback_cfproxy_priority = args.cfproxy_priority
    proxy_config.cfproxy_h2_media = not args.no_cfproxy_h2
    user_cf_domains = [d.strip() for d in [args.cfproxy_domain] if d.strip()]
    proxy_config.cfproxy_user_domains = user_cf_domains
    cli_worker_domains = normalize_cfproxy_worker_domains(
        args.cfproxy_worker_domain)
    if cli_worker_domains:
        proxy_config.cfproxy_worker_domains = cli_worker_domains
    proxy_config.fake_tls_domain = args.fake_tls_domain.strip()
    proxy_config.proxy_protocol = args.proxy_protocol

    log_level = logging.DEBUG if args.verbose else logging.INFO
    log_fmt = logging.Formatter('%(asctime)s  %(levelname)-5s  %(message)s',
                                datefmt='%H:%M:%S')
    root = logging.getLogger()
    root.setLevel(log_level)

    console = logging.StreamHandler()
    console.setFormatter(log_fmt)
    root.addHandler(console)

    if args.log_file:
        fh = logging.handlers.RotatingFileHandler(
            args.log_file,
            maxBytes=max(32 * 1024, int(args.log_max_mb * 1024 * 1024)),
            backupCount=max(0, args.log_backups),
            encoding='utf-8',
        )
        fh.setFormatter(log_fmt)
        root.addHandler(fh)

    logging.getLogger('asyncio').setLevel(logging.WARNING)

    try:
        asyncio.run(_run())
    except KeyboardInterrupt:
        log.info("Shutting down. Final stats: %s", stats.summary())


if __name__ == '__main__':
    main()