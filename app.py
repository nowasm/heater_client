"""Local Web Control Panel & Minute-Precise Scheduler for Qianfeng (Tuya) Water Heater."""

from __future__ import annotations

import argparse
import json
import mimetypes
import socket
import time
import urllib.parse
from datetime import datetime
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

from scheduler import HeaterScheduler
from storage import StateStore
from tuya_protocol import HAS_TINYTUYA, HeaterController, scan_lan_devices

BASE_DIR = Path(__file__).resolve().parent
STATIC_DIR = BASE_DIR / "static"


def get_lan_ip() -> str:
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.connect(("223.5.5.5", 80))
        ip = s.getsockname()[0]
        s.close()
        return ip
    except Exception:
        return "127.0.0.1"


class AppContext:
    def __init__(self, port: int) -> None:
        self.port = port
        self.store = StateStore()
        self.controller = HeaterController(self.store)
        self.scheduler = HeaterScheduler(self.store, self.controller)
        self.scheduler.start()


def make_handler(ctx: AppContext) -> type[BaseHTTPRequestHandler]:
    class Handler(BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
            # Concise server log
            print(f"[{datetime.now().strftime('%H:%M:%S')}] {self.address_string()} {format % args}")

        def _send_json(self, payload: Any, status: int = 200) -> None:
            raw = json.dumps(payload, ensure_ascii=False).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(raw)))
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            self.wfile.write(raw)

        def _read_json(self) -> dict[str, Any]:
            length = int(self.headers.get("Content-Length") or 0)
            if length <= 0:
                return {}
            body = self.rfile.read(length)
            return json.loads(body.decode("utf-8"))

        def _serve_file(self, file_path: Path) -> None:
            if not file_path.exists() or not file_path.is_file():
                self.send_error(HTTPStatus.NOT_FOUND, "Not Found")
                return
            mime, _ = mimetypes.guess_type(str(file_path))
            content = file_path.read_bytes()
            self.send_response(HTTPStatus.OK)
            self.send_header("Content-Type", f"{mime or 'application/octet-stream'}; charset=utf-8")
            self.send_header("Content-Length", str(len(content)))
            self.send_header("Cache-Control", "no-cache")
            self.end_headers()
            self.wfile.write(content)

        def do_GET(self) -> None:  # noqa: N802
            parsed = urllib.parse.urlparse(self.path)
            path = parsed.path

            if path in ("/", "/index.html"):
                self._serve_file(STATIC_DIR / "index.html")
                return

            if path.startswith("/static/"):
                rel = path[len("/static/") :]
                target = (STATIC_DIR / rel).resolve()
                if STATIC_DIR in target.parents:
                    self._serve_file(target)
                    return
                self.send_error(HTTPStatus.FORBIDDEN)
                return

            try:
                if path == "/api/state":
                    query = urllib.parse.parse_qs(parsed.query)
                    include_status = query.get("poll", ["1"])[0] != "0"
                    status = ctx.controller.get_status() if include_status else None
                    self._send_json(
                        {
                            "ok": True,
                            "server_time": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
                            "server_ts": time.time(),
                            "lan_url": f"http://{get_lan_ip()}:{ctx.port}",
                            "has_tinytuya": HAS_TINYTUYA,
                            "device": ctx.store.get_device_config(),
                            "status": status,
                            "schedules": ctx.store.list_schedules(),
                            "countdown": ctx.store.get_countdown(),
                            "next_upcoming": ctx.scheduler.get_next_upcoming(),
                            "logs": ctx.store.get_logs(50),
                        }
                    )
                    return

                if path == "/api/status":
                    self._send_json({"ok": True, "status": ctx.controller.get_status()})
                    return

                if path == "/api/schedules":
                    self._send_json({"ok": True, "schedules": ctx.store.list_schedules()})
                    return

                if path == "/api/logs":
                    self._send_json({"ok": True, "logs": ctx.store.get_logs(100)})
                    return

                self._send_json({"ok": False, "error": "API 路径不存在"}, status=404)
            except Exception as exc:
                self._send_json({"ok": False, "error": str(exc)}, status=500)

        def do_POST(self) -> None:  # noqa: N802
            parsed = urllib.parse.urlparse(self.path)
            path = parsed.path
            try:
                data = self._read_json()

                if path == "/api/control":
                    action = str(data.get("action") or "")
                    target_temp = data.get("target_temp")
                    if target_temp is not None:
                        target_temp = int(target_temp)
                    res = ctx.controller.execute_action(action, target_temp=target_temp, source="手动控制")
                    status = ctx.controller.get_status()
                    self._send_json({"ok": True, "result": res, "status": status})
                    return

                if path == "/api/dp":
                    dp_key = str(data.get("dp") or "").strip()
                    if not dp_key:
                        raise ValueError("请填写 DP 编号或云端 Code")
                    res = ctx.controller.set_raw_dp(dp_key, data.get("value"))
                    status = ctx.controller.get_status()
                    self._send_json({"ok": True, "result": res, "status": status})
                    return

                if path == "/api/config":
                    updated = ctx.store.update_device_config(data)
                    status = ctx.controller.get_status()
                    self._send_json({"ok": True, "device": updated, "status": status})
                    return

                if path == "/api/scan":
                    timeout = float(data.get("timeout", 5.0))
                    result = scan_lan_devices(timeout=timeout)
                    self._send_json({"ok": True, **result})
                    return

                if path == "/api/cloud/import":
                    cfg = ctx.store.get_device_config()
                    region = str(data.get("cloud_region") or cfg.get("cloud_region") or "cn")
                    access_id = str(data.get("cloud_access_id") or cfg.get("cloud_access_id") or "")
                    access_secret = str(data.get("cloud_access_secret") or cfg.get("cloud_access_secret") or "")
                    device_id = str(data.get("device_id") or cfg.get("device_id") or "")
                    uid = str(data.get("cloud_uid") or cfg.get("cloud_uid") or "")
                    res = ctx.controller.fetch_cloud_devices_and_specs(
                        region=region,
                        access_id=access_id,
                        access_secret=access_secret,
                        device_id=device_id,
                        uid=uid,
                    )
                    self._send_json({"ok": True, **res})
                    return

                if path == "/api/schedules":
                    item = ctx.store.upsert_schedule(data)
                    self._send_json(
                        {
                            "ok": True,
                            "schedule": item,
                            "schedules": ctx.store.list_schedules(),
                            "next_upcoming": ctx.scheduler.get_next_upcoming(),
                        }
                    )
                    return

                if path.startswith("/api/schedules/") and path.endswith("/toggle"):
                    sched_id = path.split("/")[3]
                    item = ctx.store.toggle_schedule(sched_id, bool(data.get("enabled")))
                    self._send_json(
                        {
                            "ok": True,
                            "schedule": item,
                            "schedules": ctx.store.list_schedules(),
                            "next_upcoming": ctx.scheduler.get_next_upcoming(),
                        }
                    )
                    return

                if path.startswith("/api/schedules/") and path.endswith("/run"):
                    sched_id = path.split("/")[3]
                    match = next((s for s in ctx.store.list_schedules() if s["id"] == sched_id), None)
                    if not match:
                        self._send_json({"ok": False, "error": "定时任务不存在"}, status=404)
                        return
                    res = ctx.controller.execute_action(
                        match["action"],
                        target_temp=match.get("target_temp"),
                        source=f"立即测试[{match.get('name')}]",
                    )
                    status = ctx.controller.get_status()
                    self._send_json({"ok": True, "result": res, "status": status})
                    return

                if path == "/api/countdown":
                    minutes = int(data.get("minutes", 0))
                    if not (1 <= minutes <= 1440):
                        raise ValueError("倒计时分钟数需在 1 ~ 1440 分钟之间")
                    action = str(data.get("action", "off"))
                    if action not in ("on", "off", "on_temp"):
                        raise ValueError("无效的倒计时动作")
                    target_temp = int(data["target_temp"]) if action == "on_temp" and data.get("target_temp") else None
                    cd = ctx.store.set_countdown(
                        {
                            "active": True,
                            "action": action,
                            "target_temp": target_temp,
                            "duration_minutes": minutes,
                            "target_ts": time.time() + minutes * 60,
                            "created_at": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
                        }
                    )
                    self._send_json(
                        {
                            "ok": True,
                            "countdown": cd,
                            "next_upcoming": ctx.scheduler.get_next_upcoming(),
                        }
                    )
                    return

                self._send_json({"ok": False, "error": "API 路径不存在"}, status=404)
            except ValueError as exc:
                self._send_json({"ok": False, "error": str(exc)}, status=400)
            except Exception as exc:
                self._send_json({"ok": False, "error": str(exc)}, status=500)

        def do_DELETE(self) -> None:  # noqa: N802
            parsed = urllib.parse.urlparse(self.path)
            path = parsed.path
            try:
                if path.startswith("/api/schedules/"):
                    sched_id = path.split("/")[3]
                    deleted = ctx.store.delete_schedule(sched_id)
                    self._send_json(
                        {
                            "ok": deleted,
                            "schedules": ctx.store.list_schedules(),
                            "next_upcoming": ctx.scheduler.get_next_upcoming(),
                        }
                    )
                    return

                if path == "/api/countdown":
                    cd = ctx.store.clear_countdown()
                    self._send_json(
                        {
                            "ok": True,
                            "countdown": cd,
                            "next_upcoming": ctx.scheduler.get_next_upcoming(),
                        }
                    )
                    return

                if path == "/api/logs":
                    ctx.store.clear_logs()
                    self._send_json({"ok": True, "logs": []})
                    return

                self._send_json({"ok": False, "error": "API 路径不存在"}, status=404)
            except Exception as exc:
                self._send_json({"ok": False, "error": str(exc)}, status=500)

    return Handler


def main() -> None:
    parser = argparse.ArgumentParser(description="前锋热水器分钟级定时控制客户端")
    parser.add_argument("--host", default="0.0.0.0", help="监听地址（默认 0.0.0.0，局域网手机可访问）")
    parser.add_argument("--port", type=int, default=8765, help="监听端口（默认 8765）")
    args = parser.parse_args()

    ctx = AppContext(port=args.port)
    server = ThreadingHTTPServer((args.host, args.port), make_handler(ctx))
    lan_ip = get_lan_ip()
    print("=" * 56)
    print(" 前锋热水器 · 分钟级精准定时控制面板已启动")
    print(f" 本机访问: http://127.0.0.1:{args.port}")
    print(f" 手机访问: http://{lan_ip}:{args.port}  (同一 Wi-Fi)")
    print("=" * 56)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\n正在关闭服务...")
    finally:
        ctx.scheduler.stop()
        server.server_close()


if __name__ == "__main__":
    main()
