"""Tuya Local LAN (v3.1/3.3/3.4/3.5), LAN Discovery, Tuya Cloud OpenAPI, and Mock Device Driver."""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import select
import socket
import struct
import time
import urllib.parse
import uuid
import zlib
from typing import Any

import requests
from Crypto.Cipher import AES
from Crypto.Util.Padding import pad, unpad

from storage import StateStore

try:
    import tinytuya  # type: ignore

    HAS_TINYTUYA = True
except ImportError:
    tinytuya = None
    HAS_TINYTUYA = False


# Standard Tuya LAN UDP broadcast decryption key: MD5("yGAdlopoPVldABfn")
UDP_KEY = hashlib.md5(b"yGAdlopoPVldABfn").digest()

PREFIX_55AA = 0x000055AA
SUFFIX_55AA = 0x0000AA55
PREFIX_6699 = 0x00006699
SUFFIX_6699 = 0x00009966

CMD_SESS_KEY_NEG_START = 0x03
CMD_SESS_KEY_NEG_RESP = 0x04
CMD_SESS_KEY_NEG_FINISH = 0x05
CMD_CONTROL = 0x07
CMD_STATUS = 0x08
CMD_HEART_BEAT = 0x09
CMD_DP_QUERY = 0x0A
CMD_CONTROL_NEW = 0x0D
CMD_DP_QUERY_NEW = 0x10
CMD_UPDATEDPS = 0x12

CLOUD_ENDPOINTS = {
    "cn": "https://openapi.tuyacn.com",
    "us": "https://openapi.tuyaus.com",
    "eu": "https://openapi.tuyaeu.com",
    "in": "https://openapi.tuyain.com",
}


def _aes_ecb_encrypt(key: bytes, data: bytes, use_pad: bool = True) -> bytes:
    cipher = AES.new(key, AES.MODE_ECB)
    return cipher.encrypt(pad(data, 16) if use_pad else data)


def _aes_ecb_decrypt(key: bytes, data: bytes, use_unpad: bool = True) -> bytes:
    cipher = AES.new(key, AES.MODE_ECB)
    raw = cipher.decrypt(data)
    return unpad(raw, 16) if use_unpad else raw


def _aes_gcm_encrypt(key: bytes, iv: bytes, plaintext: bytes, aad: bytes) -> tuple[bytes, bytes]:
    cipher = AES.new(key, AES.MODE_GCM, nonce=iv)
    cipher.update(aad)
    return cipher.encrypt_and_digest(plaintext)


def _aes_gcm_decrypt(key: bytes, iv: bytes, ciphertext: bytes, tag: bytes, aad: bytes) -> bytes:
    cipher = AES.new(key, AES.MODE_GCM, nonce=iv)
    cipher.update(aad)
    return cipher.decrypt_and_verify(ciphertext, tag)


def _hmac_sha256(key: bytes, data: bytes) -> bytes:
    return hmac.new(key, data, hashlib.sha256).digest()


def _xor_bytes(a: bytes, b: bytes) -> bytes:
    return bytes(x ^ y for x, y in zip(a, b))


def _get_local_ipv4() -> str:
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.connect(("223.5.5.5", 80))
        ip = s.getsockname()[0]
        s.close()
        return ip
    except Exception:
        return "127.0.0.1"


def _build_v35_discovery_probe(local_ip: str) -> bytes:
    payload = json.dumps({"from": "app", "ip": local_ip}, separators=(",", ":")).encode("utf-8")
    iv = os.urandom(12)
    body_len = len(iv) + len(payload) + 16
    header = struct.pack(">IHIII", PREFIX_6699, 0, 1, 0x25, body_len)
    aad = header[4:18]
    ct, tag = _aes_gcm_encrypt(UDP_KEY, iv, payload, aad)
    return header + iv + ct + tag + struct.pack(">I", SUFFIX_6699)


def _parse_udp_packet(data: bytes, port: int) -> dict[str, Any] | None:
    if len(data) < 28:
        return None
    prefix = struct.unpack(">I", data[:4])[0]
    try:
        if prefix == PREFIX_55AA:
            payload = data[20:-8]
            if port == 6666:
                text = payload.decode("utf-8", errors="ignore").strip("\x00")
            else:
                text = _aes_ecb_decrypt(UDP_KEY, payload).decode("utf-8", errors="ignore").strip("\x00")
            return json.loads(text)
        if prefix == PREFIX_6699 and len(data) >= 18 + 12 + 16 + 4:
            aad = data[4:18]
            iv = data[18:30]
            ct = data[30:-20]
            tag = data[-20:-4]
            plain = _aes_gcm_decrypt(UDP_KEY, iv, ct, tag, aad)
            # First 4 bytes are retcode
            if len(plain) > 4 and plain[4:5] == b"{":
                plain = plain[4:]
            text = plain.decode("utf-8", errors="ignore").strip("\x00")
            return json.loads(text)
    except Exception:
        return None
    return None


def scan_lan_devices(timeout: float = 5.0) -> dict[str, Any]:
    """Listen on Tuya UDP ports 6666/6667/7000 and send a v3.5 probe."""
    timeout = max(2.0, min(15.0, float(timeout)))
    local_ip = _get_local_ipv4()
    sockets: list[tuple[int, socket.socket]] = []
    bind_errors: list[str] = []

    for port in (6666, 6667, 7000):
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        try:
            s.bind(("", port))
            sockets.append((port, s))
        except Exception as exc:
            bind_errors.append(f"UDP {port}: {exc}")
            s.close()

    # Send active v3.5 broadcast probe
    try:
        probe_sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        probe_sock.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
        probe_pkt = _build_v35_discovery_probe(local_ip)
        probe_sock.sendto(probe_pkt, ("255.255.255.255", 7000))
        probe_sock.close()
    except Exception:
        pass

    discovered: dict[str, dict[str, Any]] = {}
    deadline = time.time() + timeout
    try:
        while time.time() < deadline and sockets:
            remaining = max(0.1, deadline - time.time())
            ready, _, _ = select.select([s for _, s in sockets], [], [], min(0.5, remaining))
            for sock in ready:
                try:
                    data, addr = sock.recvfrom(4096)
                except Exception:
                    continue
                port = sock.getsockname()[1]
                parsed = _parse_udp_packet(data, port)
                if not parsed:
                    continue
                gw_id = str(parsed.get("gwId") or parsed.get("id") or addr[0])
                discovered[gw_id] = {
                    "gwId": gw_id,
                    "ip": str(parsed.get("ip") or addr[0]),
                    "version": str(parsed.get("version") or ("3.5" if port == 7000 else "3.3")),
                    "productKey": str(parsed.get("productKey") or ""),
                    "encrypt": bool(parsed.get("encrypt", port != 6666)),
                    "active": parsed.get("active"),
                    "port": port,
                }
    finally:
        for _, s in sockets:
            try:
                s.close()
            except Exception:
                pass

    return {
        "local_ip": local_ip,
        "devices": list(discovered.values()),
        "bind_errors": bind_errors,
    }


def _recv_exact(sock: socket.socket, n: int) -> bytes:
    buf = bytearray()
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise ConnectionError("设备关闭了 TCP 连接")
        buf.extend(chunk)
    return bytes(buf)


class TuyaLanDevice:
    """Pure-Python + PyCryptodome Tuya LAN client supporting protocol 3.1 / 3.3 / 3.4 / 3.5."""

    def __init__(
        self,
        dev_id: str,
        ip: str,
        local_key: str,
        version: str = "3.3",
        timeout: float = 5.0,
    ) -> None:
        self.dev_id = dev_id.strip()
        self.ip = ip.strip()
        self.local_key = local_key.encode("utf-8")
        self.version = str(version or "3.3").strip()
        self.timeout = timeout
        self._seqno = 1
        self._session_key = self.local_key

    def _next_seq(self) -> int:
        seq = self._seqno
        self._seqno += 1
        return seq

    def _pack_55aa(self, cmd: int, payload: bytes, use_hmac: bool = False) -> bytes:
        seq = self._next_seq()
        if use_hmac:
            header = struct.pack(">IIII", PREFIX_55AA, seq, cmd, len(payload) + 36)
            digest = _hmac_sha256(self._session_key, header + payload)
            return header + payload + digest + struct.pack(">I", SUFFIX_55AA)
        header = struct.pack(">IIII", PREFIX_55AA, seq, cmd, len(payload) + 8)
        crc = zlib.crc32(header + payload) & 0xFFFFFFFF
        return header + payload + struct.pack(">II", crc, SUFFIX_55AA)

    def _pack_6699(self, cmd: int, plaintext: bytes) -> bytes:
        seq = self._next_seq()
        iv = os.urandom(12)
        body_len = len(iv) + len(plaintext) + 16
        header = struct.pack(">IHIII", PREFIX_6699, 0, seq, cmd, body_len)
        aad = header[4:18]
        ct, tag = _aes_gcm_encrypt(self._session_key, iv, plaintext, aad)
        return header + iv + ct + tag + struct.pack(">I", SUFFIX_6699)

    def _recv_frame(self, sock: socket.socket) -> tuple[int, int, bytes]:
        prefix_bytes = _recv_exact(sock, 4)
        prefix = struct.unpack(">I", prefix_bytes)[0]
        if prefix == PREFIX_55AA:
            rest_hdr = _recv_exact(sock, 12)
            seq, cmd, length = struct.unpack(">III", rest_hdr)
            body = _recv_exact(sock, length)
            if self.version == "3.4":
                # 4 bytes retcode + payload + 32 bytes hmac + 4 bytes suffix
                retcode = struct.unpack(">I", body[:4])[0]
                payload = body[4:-36]
                return cmd, retcode, payload
            retcode = struct.unpack(">I", body[:4])[0]
            payload = body[4:-8]
            return cmd, retcode, payload
        if prefix == PREFIX_6699:
            rest_hdr = _recv_exact(sock, 14)
            _ver, seq, cmd, length = struct.unpack(">HIII", rest_hdr)
            body = _recv_exact(sock, length + 4)
            iv = body[:12]
            ct = body[12:-20]
            tag = body[-20:-4]
            plain = _aes_gcm_decrypt(self._session_key, iv, ct, tag, rest_hdr)
            retcode = struct.unpack(">I", plain[:4])[0] if len(plain) >= 4 else 0
            return cmd, retcode, plain[4:]
        raise ValueError(f"收到未知协议帧头: 0x{prefix:08x}")

    def _negotiate_session_key(self, sock: socket.socket) -> None:
        self._session_key = self.local_key
        local_nonce = os.urandom(16)
        if self.version == "3.4":
            enc_nonce = _aes_ecb_encrypt(self.local_key, local_nonce, use_pad=True)
            sock.sendall(self._pack_55aa(CMD_SESS_KEY_NEG_START, enc_nonce, use_hmac=True))
            cmd, _ret, payload = self._recv_frame(sock)
            if cmd != CMD_SESS_KEY_NEG_RESP:
                raise RuntimeError(f"v3.4 会话协商失败，返回命令码 {cmd}")
            dec = _aes_ecb_decrypt(self.local_key, payload, use_unpad=True)
            remote_nonce = dec[:16]
            expected_hmac = _hmac_sha256(self.local_key, local_nonce)
            if dec[16:48] != expected_hmac:
                raise RuntimeError("v3.4 握手校验失败，请检查 Local Key 是否正确")
            finish_payload = _aes_ecb_encrypt(
                self.local_key,
                _hmac_sha256(self.local_key, remote_nonce),
                use_pad=True,
            )
            sock.sendall(self._pack_55aa(CMD_SESS_KEY_NEG_FINISH, finish_payload, use_hmac=True))
            self._session_key = _aes_ecb_encrypt(
                self.local_key,
                _xor_bytes(local_nonce, remote_nonce),
                use_pad=False,
            )
        elif self.version == "3.5":
            sock.sendall(self._pack_6699(CMD_SESS_KEY_NEG_START, local_nonce))
            cmd, _ret, payload = self._recv_frame(sock)
            if cmd != CMD_SESS_KEY_NEG_RESP or len(payload) < 48:
                raise RuntimeError(f"v3.5 会话协商失败，返回命令码 {cmd}")
            remote_nonce = payload[:16]
            expected_hmac = _hmac_sha256(self.local_key, local_nonce)
            if payload[16:48] != expected_hmac:
                raise RuntimeError("v3.5 握手校验失败，请检查 Local Key 是否正确")
            sock.sendall(self._pack_6699(CMD_SESS_KEY_NEG_FINISH, _hmac_sha256(self.local_key, remote_nonce)))
            xored = _xor_bytes(local_nonce, remote_nonce)
            ct, _tag = _aes_gcm_encrypt(self.local_key, local_nonce[:12], xored, b"")
            self._session_key = ct

    def _decrypt_payload_json(self, payload: bytes) -> dict[str, Any]:
        if not payload:
            return {}
        if self.version == "3.1":
            if payload.startswith(b"{"):
                return json.loads(payload.decode("utf-8"))
            if payload.startswith(b"3.1"):
                raw_b64 = payload[19:]
                dec = _aes_ecb_decrypt(self.local_key, base64.b64decode(raw_b64))
                return json.loads(dec.decode("utf-8"))
            return json.loads(payload.decode("utf-8"))

        if self.version == "3.3":
            if payload.startswith(b"3.3"):
                payload = payload[15:]
            dec = _aes_ecb_decrypt(self.local_key, payload)
            return json.loads(dec.decode("utf-8"))

        if self.version == "3.4":
            dec = _aes_ecb_decrypt(self._session_key, payload)
            if dec.startswith(b"3.4"):
                dec = dec[15:]
            return json.loads(dec.decode("utf-8"))

        if self.version == "3.5":
            data = payload
            if data.startswith(b"3.5"):
                data = data[15:]
            return json.loads(data.decode("utf-8"))

        raise ValueError(f"不支持的协议版本: {self.version}")

    def _connect(self) -> socket.socket:
        sock = socket.create_connection((self.ip, 6668), timeout=self.timeout)
        sock.settimeout(self.timeout)
        if self.version in ("3.4", "3.5"):
            self._negotiate_session_key(sock)
        return sock

    def status(self) -> dict[str, Any]:
        if HAS_TINYTUYA and tinytuya is not None:
            dev = tinytuya.OutletDevice(self.dev_id, self.ip, self.local_key.decode("utf-8"))
            dev.set_version(float(self.version))
            dev.set_socketTimeout(self.timeout)
            res = dev.status()
            if isinstance(res, dict) and "Error" in res:
                raise RuntimeError(f"TinyTuya 错误: {res.get('Error')}")
            return res

        sock = self._connect()
        try:
            if self.version == "3.1":
                body = json.dumps({"gwId": self.dev_id, "devId": self.dev_id}, separators=(",", ":")).encode("utf-8")
                sock.sendall(self._pack_55aa(CMD_DP_QUERY, body))
            elif self.version == "3.3":
                body = json.dumps(
                    {"gwId": self.dev_id, "devId": self.dev_id, "uid": self.dev_id, "t": str(int(time.time()))},
                    separators=(",", ":"),
                ).encode("utf-8")
                enc = _aes_ecb_encrypt(self.local_key, body)
                sock.sendall(self._pack_55aa(CMD_DP_QUERY, enc))
            elif self.version == "3.4":
                enc = _aes_ecb_encrypt(self._session_key, b"{}")
                sock.sendall(self._pack_55aa(CMD_DP_QUERY_NEW, enc, use_hmac=True))
            elif self.version == "3.5":
                sock.sendall(self._pack_6699(CMD_DP_QUERY_NEW, b"{}"))
            else:
                raise ValueError(f"不支持的协议版本: {self.version}")

            _cmd, _ret, payload = self._recv_frame(sock)
            parsed = self._decrypt_payload_json(payload)
            if "data" in parsed and isinstance(parsed["data"], dict) and "dps" in parsed["data"]:
                return {"dps": parsed["data"]["dps"], "raw": parsed}
            return parsed
        finally:
            try:
                sock.close()
            except Exception:
                pass

    def set_dps(self, dps: dict[str, Any]) -> dict[str, Any]:
        if HAS_TINYTUYA and tinytuya is not None:
            dev = tinytuya.OutletDevice(self.dev_id, self.ip, self.local_key.decode("utf-8"))
            dev.set_version(float(self.version))
            dev.set_socketTimeout(self.timeout)
            res = dev.set_multiple_values(dps)
            if isinstance(res, dict) and "Error" in res:
                raise RuntimeError(f"TinyTuya 下发失败: {res.get('Error')}")
            return res if isinstance(res, dict) else {"result": res}

        sock = self._connect()
        try:
            now_ts = int(time.time())
            if self.version == "3.1":
                js = json.dumps(
                    {"devId": self.dev_id, "uid": self.dev_id, "t": str(now_ts), "dps": dps},
                    separators=(",", ":"),
                ).encode("utf-8")
                b64 = base64.b64encode(_aes_ecb_encrypt(self.local_key, js)).decode("ascii")
                pre = f"data={b64}||lpv=3.1||{self.local_key.decode('utf-8')}"
                sig = hashlib.md5(pre.encode("utf-8")).hexdigest()[8:24].encode("ascii")
                payload = b"3.1" + sig + b64.encode("ascii")
                sock.sendall(self._pack_55aa(CMD_CONTROL, payload))
            elif self.version == "3.3":
                js = json.dumps(
                    {"gwId": self.dev_id, "devId": self.dev_id, "uid": self.dev_id, "t": str(now_ts), "dps": dps},
                    separators=(",", ":"),
                ).encode("utf-8")
                payload = b"3.3" + b"\x00" * 12 + _aes_ecb_encrypt(self.local_key, js)
                sock.sendall(self._pack_55aa(CMD_CONTROL, payload))
            elif self.version == "3.4":
                js = json.dumps(
                    {"protocol": 5, "t": now_ts, "data": {"dps": dps}},
                    separators=(",", ":"),
                ).encode("utf-8")
                plain = b"3.4" + b"\x00" * 12 + js
                payload = _aes_ecb_encrypt(self._session_key, plain)
                sock.sendall(self._pack_55aa(CMD_CONTROL_NEW, payload, use_hmac=True))
            elif self.version == "3.5":
                js = json.dumps(
                    {"protocol": 5, "t": now_ts, "data": {"dps": dps}},
                    separators=(",", ":"),
                ).encode("utf-8")
                plain = b"3.5" + b"\x00" * 12 + js
                sock.sendall(self._pack_6699(CMD_CONTROL_NEW, plain))
            else:
                raise ValueError(f"不支持的协议版本: {self.version}")

            # Wait briefly for ack/status frame
            try:
                _cmd, _ret, resp_payload = self._recv_frame(sock)
                if resp_payload:
                    return self._decrypt_payload_json(resp_payload)
            except socket.timeout:
                pass
            return {"ok": True, "dps": dps}
        finally:
            try:
                sock.close()
            except Exception:
                pass


class TuyaCloudClient:
    """Official Tuya IoT Platform OpenAPI v2.0 client."""

    def __init__(self, region: str, access_id: str, access_secret: str) -> None:
        self.region = (region or "cn").lower()
        self.base_url = CLOUD_ENDPOINTS.get(self.region, CLOUD_ENDPOINTS["cn"])
        self.access_id = access_id.strip()
        self.access_secret = access_secret.strip()
        self._token: str = ""
        self._token_expire_at: float = 0.0

    def _sign_headers(
        self,
        method: str,
        path_with_query: str,
        body_bytes: bytes = b"",
        access_token: str = "",
    ) -> dict[str, str]:
        t = str(int(time.time() * 1000))
        nonce = uuid.uuid4().hex
        content_sha256 = hashlib.sha256(body_bytes).hexdigest()
        string_to_sign = f"{method.upper()}\n{content_sha256}\n\n{path_with_query}"
        sign_str = f"{self.access_id}{access_token}{t}{nonce}{string_to_sign}"
        sign = hmac.new(
            self.access_secret.encode("utf-8"),
            sign_str.encode("utf-8"),
            hashlib.sha256,
        ).hexdigest().upper()

        headers = {
            "client_id": self.access_id,
            "sign": sign,
            "t": t,
            "sign_method": "HMAC-SHA256",
            "nonce": nonce,
            "Content-Type": "application/json",
        }
        if access_token:
            headers["access_token"] = access_token
        return headers

    def _canonical_path(self, path: str, params: dict[str, Any] | None = None) -> str:
        if not params:
            return path
        sorted_items = sorted((k, str(v)) for k, v in params.items() if v is not None)
        return f"{path}?{urllib.parse.urlencode(sorted_items)}"

    def _http_call(self, method: str, url: str, headers: dict[str, str], data: bytes | None = None) -> requests.Response:
        try:
            return requests.request(method=method, url=url, headers=headers, data=data, timeout=10)
        except (requests.exceptions.ProxyError, requests.exceptions.ConnectionError):
            # Fallback to direct connection if a stale local system proxy is configured
            session = requests.Session()
            session.trust_env = False
            return session.request(method=method, url=url, headers=headers, data=data, timeout=10)

    def _ensure_token(self) -> str:
        if self._token and time.time() < self._token_expire_at - 60:
            return self._token
        if not self.access_id or not self.access_secret:
            raise ValueError("请先填写涂鸦开放平台的 Access ID 和 Access Secret")
        path = "/v1.0/token?grant_type=1"
        headers = self._sign_headers("GET", path)
        resp = self._http_call("GET", f"{self.base_url}{path}", headers=headers)
        data = resp.json()
        if not data.get("success"):
            raise RuntimeError(f"涂鸦云鉴权失败: {data.get('msg') or data}")
        result = data["result"]
        self._token = result["access_token"]
        self._token_expire_at = time.time() + int(result.get("expire_time", 7200))
        return self._token

    def request(
        self,
        method: str,
        path: str,
        params: dict[str, Any] | None = None,
        body: dict[str, Any] | None = None,
    ) -> Any:
        token = self._ensure_token()
        canonical = self._canonical_path(path, params)
        body_bytes = json.dumps(body, separators=(",", ":")).encode("utf-8") if body is not None else b""
        headers = self._sign_headers(method, canonical, body_bytes, access_token=token)
        resp = self._http_call(
            method.upper(),
            f"{self.base_url}{canonical}",
            headers=headers,
            data=body_bytes if body is not None else None,
        )
        data = resp.json()
        if not data.get("success"):
            raise RuntimeError(f"涂鸦云 API 错误 ({data.get('code')}): {data.get('msg') or data}")
        return data.get("result")

    def get_device_info(self, device_id: str) -> dict[str, Any]:
        return self.request("GET", f"/v1.0/devices/{device_id}")

    def get_user_devices(self, uid: str) -> list[dict[str, Any]]:
        return self.request("GET", f"/v1.0/users/{uid}/devices")

    def get_device_specification(self, device_id: str) -> dict[str, Any]:
        return self.request("GET", f"/v1.0/iot-03/devices/{device_id}/specification")

    def get_device_status(self, device_id: str) -> list[dict[str, Any]]:
        return self.request("GET", f"/v1.0/iot-03/devices/{device_id}/status")

    def send_commands(self, device_id: str, commands: list[dict[str, Any]]) -> Any:
        return self.request("POST", f"/v1.0/iot-03/devices/{device_id}/commands", body={"commands": commands})


class HeaterController:
    """Unified water heater controller supporting Mock, Tuya LAN, and Tuya Cloud."""

    def __init__(self, store: StateStore) -> None:
        self.store = store

    def _build_cloud_client(self, cfg: dict[str, Any]) -> TuyaCloudClient:
        return TuyaCloudClient(
            region=cfg.get("cloud_region", "cn"),
            access_id=cfg.get("cloud_access_id", ""),
            access_secret=cfg.get("cloud_access_secret", ""),
        )

    def _build_lan_device(self, cfg: dict[str, Any]) -> TuyaLanDevice:
        dev_id = cfg.get("device_id", "").strip()
        ip = cfg.get("ip", "").strip()
        local_key = cfg.get("local_key", "").strip()
        if not dev_id or not ip or not local_key:
            raise ValueError("局域网模式需要填写 Device ID、设备 IP 和 Local Key")
        return TuyaLanDevice(
            dev_id=dev_id,
            ip=ip,
            local_key=local_key,
            version=cfg.get("protocol_version", "3.3"),
        )

    def _temp_to_raw(self, temp: int, cfg: dict[str, Any]) -> int:
        scale = int(cfg.get("temp_scale") or 1)
        return int(round(temp * scale))

    def _raw_to_temp(self, val: Any, cfg: dict[str, Any]) -> float | int | None:
        if val is None:
            return None
        try:
            scale = int(cfg.get("temp_scale") or 1)
            num = float(val) / scale
            return int(num) if num.is_integer() else round(num, 1)
        except Exception:
            return None

    def get_status(self) -> dict[str, Any]:
        cfg = self.store.get_device_config()
        mode = cfg.get("mode", "mock")

        if mode == "mock":
            ms = self.store.get_mock_state()
            sw_dp = str(cfg.get("switch_dp", "1"))
            ts_dp = str(cfg.get("temp_set_dp", "2"))
            tc_dp = str(cfg.get("temp_current_dp", "3"))
            # Simulate gentle water temperature convergence
            if ms["power"] and ms["temp_current"] < ms["temp_set"]:
                ms["heating"] = True
            else:
                ms["heating"] = False
            raw_dps = {
                sw_dp: bool(ms["power"]),
                ts_dp: self._temp_to_raw(ms["temp_set"], cfg),
                tc_dp: self._temp_to_raw(ms["temp_current"], cfg),
                "10": bool(ms["heating"]),
            }
            return {
                "online": True,
                "mode": "mock",
                "name": cfg.get("name", "前锋热水器"),
                "power": bool(ms["power"]),
                "temp_set": ms["temp_set"],
                "temp_current": ms["temp_current"],
                "heating": bool(ms["heating"]),
                "raw_dps": raw_dps,
                "message": "模拟设备运行中（可在连接设置中切换为真实热水器）",
            }

        if mode == "lan":
            try:
                dev = self._build_lan_device(cfg)
                res = dev.status()
                dps = res.get("dps", res) if isinstance(res, dict) else {}
                sw_dp = str(cfg.get("switch_dp", "1"))
                ts_dp = str(cfg.get("temp_set_dp", "2"))
                tc_dp = str(cfg.get("temp_current_dp", "3"))
                return {
                    "online": True,
                    "mode": "lan",
                    "name": cfg.get("name", "前锋热水器"),
                    "power": bool(dps.get(sw_dp)) if sw_dp in dps else None,
                    "temp_set": self._raw_to_temp(dps.get(ts_dp), cfg),
                    "temp_current": self._raw_to_temp(dps.get(tc_dp), cfg),
                    "heating": None,
                    "raw_dps": dps,
                    "message": f"局域网直连正常 ({cfg.get('ip')}, v{cfg.get('protocol_version')})",
                }
            except Exception as exc:
                if cfg.get("lan_fallback_to_cloud") and cfg.get("cloud_access_id"):
                    try:
                        status = self._get_cloud_status(cfg)
                        status["message"] = f"局域网不可达（{exc}），已自动回退到云端读取"
                        return status
                    except Exception:
                        pass
                return {
                    "online": False,
                    "mode": "lan",
                    "name": cfg.get("name", "前锋热水器"),
                    "power": None,
                    "temp_set": None,
                    "temp_current": None,
                    "heating": None,
                    "raw_dps": {},
                    "message": f"局域网读取失败: {exc}",
                }

        if mode == "cloud":
            try:
                return self._get_cloud_status(cfg)
            except Exception as exc:
                return {
                    "online": False,
                    "mode": "cloud",
                    "name": cfg.get("name", "前锋热水器"),
                    "power": None,
                    "temp_set": None,
                    "temp_current": None,
                    "heating": None,
                    "raw_dps": {},
                    "message": f"云端读取失败: {exc}",
                }

        raise ValueError(f"未知模式: {mode}")

    def _get_cloud_status(self, cfg: dict[str, Any]) -> dict[str, Any]:
        dev_id = cfg.get("device_id", "").strip()
        if not dev_id:
            raise ValueError("请填写 Device ID")
        client = self._build_cloud_client(cfg)
        items = client.get_device_status(dev_id) or []
        kv = {item["code"]: item["value"] for item in items if "code" in item}
        sw_code = cfg.get("cloud_switch_code", "switch")
        ts_code = cfg.get("cloud_temp_code", "temp_set")
        tc_val = kv.get("temp_current", kv.get("water_temp"))
        return {
            "online": True,
            "mode": "cloud",
            "name": cfg.get("name", "前锋热水器"),
            "power": bool(kv.get(sw_code)) if sw_code in kv else None,
            "temp_set": self._raw_to_temp(kv.get(ts_code), cfg),
            "temp_current": self._raw_to_temp(tc_val, cfg),
            "heating": None,
            "raw_dps": kv,
            "message": f"涂鸦云端连接正常 ({cfg.get('cloud_region', 'cn').upper()})",
        }

    def execute_action(
        self,
        action: str,
        target_temp: int | None = None,
        source: str = "manual",
    ) -> dict[str, Any]:
        """Execute 'on', 'off', 'on_temp', or 'set_temp' and record log."""
        cfg = self.store.get_device_config()
        mode = cfg.get("mode", "mock")
        t0 = time.perf_counter()
        action_label = {
            "on": "打开热水器",
            "off": "关闭热水器",
            "on_temp": f"打开热水器并设温 {target_temp}°C",
            "set_temp": f"设置温度 {target_temp}°C",
        }.get(action, action)

        try:
            if mode == "mock":
                updates: dict[str, Any] = {}
                if action in ("on", "on_temp"):
                    updates["power"] = True
                    updates["heating"] = True
                elif action == "off":
                    updates["power"] = False
                    updates["heating"] = False
                if target_temp is not None and action in ("on_temp", "set_temp"):
                    updates["temp_set"] = int(target_temp)
                self.store.update_mock_state(updates)
                latency = int((time.perf_counter() - t0) * 1000)
                self.store.add_log(source, action_label, "mock", True, "模拟执行成功", latency)
                return {"ok": True, "mode": "mock", "message": f"模拟执行成功：{action_label}", "latency_ms": latency}

            if mode == "lan":
                try:
                    res = self._execute_lan(cfg, action, target_temp)
                    latency = int((time.perf_counter() - t0) * 1000)
                    self.store.add_log(source, action_label, "lan", True, "局域网指令已下发", latency)
                    return {"ok": True, "mode": "lan", "message": f"局域网下发成功：{action_label}", "raw": res, "latency_ms": latency}
                except Exception as lan_exc:
                    if cfg.get("lan_fallback_to_cloud") and cfg.get("cloud_access_id"):
                        res = self._execute_cloud(cfg, action, target_temp)
                        latency = int((time.perf_counter() - t0) * 1000)
                        msg = f"局域网失败({lan_exc})，已通过云端兜底执行成功"
                        self.store.add_log(source, action_label, "cloud-fallback", True, msg, latency)
                        return {"ok": True, "mode": "cloud", "message": msg, "raw": res, "latency_ms": latency}
                    raise

            if mode == "cloud":
                res = self._execute_cloud(cfg, action, target_temp)
                latency = int((time.perf_counter() - t0) * 1000)
                self.store.add_log(source, action_label, "cloud", True, "云端指令已下发", latency)
                return {"ok": True, "mode": "cloud", "message": f"云端下发成功：{action_label}", "raw": res, "latency_ms": latency}

            raise ValueError(f"未知模式: {mode}")

        except Exception as exc:
            latency = int((time.perf_counter() - t0) * 1000)
            self.store.add_log(source, action_label, mode, False, str(exc), latency)
            raise

    def _execute_lan(self, cfg: dict[str, Any], action: str, target_temp: int | None) -> dict[str, Any]:
        dev = self._build_lan_device(cfg)
        sw_dp = str(cfg.get("switch_dp", "1"))
        ts_dp = str(cfg.get("temp_set_dp", "2"))
        dps: dict[str, Any] = {}
        if action in ("on", "on_temp"):
            dps[sw_dp] = True
        elif action == "off":
            dps[sw_dp] = False
        if target_temp is not None and action in ("on_temp", "set_temp"):
            dps[ts_dp] = self._temp_to_raw(int(target_temp), cfg)
        if not dps:
            raise ValueError("没有可下发的 DP 数据")
        return dev.set_dps(dps)

    def _execute_cloud(self, cfg: dict[str, Any], action: str, target_temp: int | None) -> Any:
        dev_id = cfg.get("device_id", "").strip()
        if not dev_id:
            raise ValueError("请先填写 Device ID")
        client = self._build_cloud_client(cfg)
        sw_code = cfg.get("cloud_switch_code", "switch")
        ts_code = cfg.get("cloud_temp_code", "temp_set")
        commands: list[dict[str, Any]] = []
        if action in ("on", "on_temp"):
            commands.append({"code": sw_code, "value": True})
        elif action == "off":
            commands.append({"code": sw_code, "value": False})
        if target_temp is not None and action in ("on_temp", "set_temp"):
            commands.append({"code": ts_code, "value": self._temp_to_raw(int(target_temp), cfg)})
        if not commands:
            raise ValueError("没有可下发的云端命令")
        return client.send_commands(dev_id, commands)

    def set_raw_dp(self, dp_key: str, value: Any) -> dict[str, Any]:
        cfg = self.store.get_device_config()
        mode = cfg.get("mode", "mock")
        t0 = time.perf_counter()
        if mode == "mock":
            sw_dp = str(cfg.get("switch_dp", "1"))
            ts_dp = str(cfg.get("temp_set_dp", "2"))
            if dp_key == sw_dp:
                self.store.update_mock_state({"power": bool(value)})
            elif dp_key == ts_dp:
                self.store.update_mock_state({"temp_set": int(value)})
            latency = int((time.perf_counter() - t0) * 1000)
            self.store.add_log("dp-debug", f"DP[{dp_key}]={value}", "mock", True, "模拟写入成功", latency)
            return {"ok": True, "dp": dp_key, "value": value}
        if mode == "lan":
            dev = self._build_lan_device(cfg)
            res = dev.set_dps({str(dp_key): value})
            latency = int((time.perf_counter() - t0) * 1000)
            self.store.add_log("dp-debug", f"DP[{dp_key}]={value}", "lan", True, "局域网 DP 写入成功", latency)
            return {"ok": True, "raw": res}
        if mode == "cloud":
            dev_id = cfg.get("device_id", "").strip()
            client = self._build_cloud_client(cfg)
            res = client.send_commands(dev_id, [{"code": str(dp_key), "value": value}])
            latency = int((time.perf_counter() - t0) * 1000)
            self.store.add_log("dp-debug", f"Code[{dp_key}]={value}", "cloud", True, "云端 DP 写入成功", latency)
            return {"ok": True, "raw": res}
        raise ValueError(f"未知模式: {mode}")

    def fetch_cloud_devices_and_specs(
        self,
        region: str,
        access_id: str,
        access_secret: str,
        device_id: str = "",
        uid: str = "",
    ) -> dict[str, Any]:
        """Use official Tuya IoT Platform OpenAPI to fetch local_key, device list, and DP specs."""
        client = TuyaCloudClient(region, access_id, access_secret)
        devices: list[dict[str, Any]] = []
        spec: dict[str, Any] | None = None

        if device_id.strip():
            info = client.get_device_info(device_id.strip())
            if info:
                devices.append(
                    {
                        "id": info.get("id"),
                        "name": info.get("name"),
                        "local_key": info.get("local_key"),
                        "ip": info.get("ip"),
                        "online": info.get("online"),
                        "category": info.get("category"),
                        "product_id": info.get("product_id"),
                        "uid": info.get("uid"),
                    }
                )
                # Also fetch all sibling devices under the same user UID if available
                user_uid = uid.strip() or str(info.get("uid") or "")
                if user_uid:
                    try:
                        all_devs = client.get_user_devices(user_uid) or []
                        seen = {d["id"] for d in devices}
                        for d in all_devs:
                            if d.get("id") not in seen:
                                devices.append(
                                    {
                                        "id": d.get("id"),
                                        "name": d.get("name"),
                                        "local_key": d.get("local_key"),
                                        "ip": d.get("ip"),
                                        "online": d.get("online"),
                                        "category": d.get("category"),
                                        "product_id": d.get("product_id"),
                                        "uid": d.get("uid"),
                                    }
                                )
                    except Exception:
                        pass
                try:
                    spec = client.get_device_specification(device_id.strip())
                except Exception:
                    spec = None
        elif uid.strip():
            all_devs = client.get_user_devices(uid.strip()) or []
            for d in all_devs:
                devices.append(
                    {
                        "id": d.get("id"),
                        "name": d.get("name"),
                        "local_key": d.get("local_key"),
                        "ip": d.get("ip"),
                        "online": d.get("online"),
                        "category": d.get("category"),
                        "product_id": d.get("product_id"),
                        "uid": d.get("uid"),
                    }
                )
        else:
            raise ValueError("请至少填写一个 Device ID 或涂鸦用户 UID")

        return {"devices": devices, "specification": spec}
