"""Persistent JSON storage for Qianfeng Water Heater Scheduler."""

from __future__ import annotations

import copy
import json
import os
import threading
import uuid
from datetime import datetime
from pathlib import Path
from typing import Any

DATA_DIR = Path(__file__).resolve().parent / "data"
STATE_FILE = DATA_DIR / "state.json"

DEFAULT_STATE: dict[str, Any] = {
    "device": {
        "mode": "mock",  # "mock" | "lan" | "cloud"
        "name": "前锋热水器",
        "device_id": "",
        "local_key": "",
        "ip": "",
        "protocol_version": "3.3",  # "3.1" | "3.3" | "3.4" | "3.5"
        "switch_dp": "1",
        "temp_set_dp": "2",
        "temp_current_dp": "3",
        "cloud_region": "cn",  # "cn" | "us" | "eu" | "in"
        "cloud_access_id": "",
        "cloud_access_secret": "",
        "cloud_uid": "",
        "cloud_switch_code": "switch",
        "cloud_temp_code": "temp_set",
        "lan_fallback_to_cloud": False,
        "temp_scale": 1,  # 1 means raw=42 -> 42°C; 10 means raw=420 -> 42.0°C
    },
    "mock_state": {
        "power": False,
        "temp_set": 42,
        "temp_current": 36,
        "heating": False,
    },
    "schedules": [
        {
            "id": "demo-morning-on",
            "name": "早晨洗漱开启（示例）",
            "enabled": False,
            "hour": 7,
            "minute": 15,
            "action": "on_temp",
            "target_temp": 42,
            "repeat": "weekdays",
            "days": [0, 1, 2, 3, 4],
            "last_triggered_key": "",
            "last_status": None,
            "last_run_at": None,
        },
        {
            "id": "demo-morning-off",
            "name": "早晨出门关闭（示例）",
            "enabled": False,
            "hour": 8,
            "minute": 5,
            "action": "off",
            "target_temp": None,
            "repeat": "weekdays",
            "days": [0, 1, 2, 3, 4],
            "last_triggered_key": "",
            "last_status": None,
            "last_run_at": None,
        },
    ],
    "countdown": {
        "active": False,
        "action": "off",
        "target_temp": None,
        "duration_minutes": 30,
        "target_ts": 0.0,
        "created_at": None,
    },
    "logs": [],
}

MAX_LOGS = 200


class StateStore:
    """Thread-safe JSON-backed state store with atomic writes."""

    def __init__(self, path: Path = STATE_FILE) -> None:
        self.path = path
        self._lock = threading.RLock()
        self._state: dict[str, Any] = copy.deepcopy(DEFAULT_STATE)
        self._load()

    def _load(self) -> None:
        with self._lock:
            DATA_DIR.mkdir(parents=True, exist_ok=True)
            if not self.path.exists():
                self._save_unlocked()
                return
            try:
                raw = json.loads(self.path.read_text(encoding="utf-8"))
                merged = copy.deepcopy(DEFAULT_STATE)
                if isinstance(raw, dict):
                    for key in ("device", "mock_state", "countdown"):
                        if isinstance(raw.get(key), dict):
                            merged[key].update(raw[key])
                    if isinstance(raw.get("schedules"), list):
                        merged["schedules"] = raw["schedules"]
                    if isinstance(raw.get("logs"), list):
                        merged["logs"] = raw["logs"][:MAX_LOGS]
                self._state = merged
            except Exception:
                # Keep defaults if file is corrupted
                self._state = copy.deepcopy(DEFAULT_STATE)

    def _save_unlocked(self) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        tmp_path = self.path.with_suffix(".json.tmp")
        tmp_path.write_text(
            json.dumps(self._state, ensure_ascii=False, indent=2),
            encoding="utf-8",
        )
        os.replace(tmp_path, self.path)

    def get_snapshot(self) -> dict[str, Any]:
        with self._lock:
            return copy.deepcopy(self._state)

    def get_device_config(self) -> dict[str, Any]:
        with self._lock:
            return copy.deepcopy(self._state["device"])

    def update_device_config(self, updates: dict[str, Any]) -> dict[str, Any]:
        with self._lock:
            allowed = set(DEFAULT_STATE["device"].keys())
            for k, v in updates.items():
                if k in allowed:
                    self._state["device"][k] = v
            self._save_unlocked()
            return copy.deepcopy(self._state["device"])

    def get_mock_state(self) -> dict[str, Any]:
        with self._lock:
            return copy.deepcopy(self._state["mock_state"])

    def update_mock_state(self, updates: dict[str, Any]) -> dict[str, Any]:
        with self._lock:
            self._state["mock_state"].update(updates)
            self._save_unlocked()
            return copy.deepcopy(self._state["mock_state"])

    def list_schedules(self) -> list[dict[str, Any]]:
        with self._lock:
            schedules = copy.deepcopy(self._state["schedules"])
            schedules.sort(key=lambda s: (int(s.get("hour", 0)), int(s.get("minute", 0)), s.get("name", "")))
            return schedules

    def upsert_schedule(self, data: dict[str, Any]) -> dict[str, Any]:
        with self._lock:
            hour = int(data.get("hour", 0))
            minute = int(data.get("minute", 0))
            if not (0 <= hour <= 23 and 0 <= minute <= 59):
                raise ValueError("时间必须在 00:00 到 23:59 之间")

            action = str(data.get("action", "on"))
            if action not in ("on", "off", "on_temp"):
                raise ValueError("动作必须是 on、off 或 on_temp")

            repeat = str(data.get("repeat", "daily"))
            if repeat not in ("once", "daily", "weekdays", "weekends", "custom"):
                raise ValueError("重复规则无效")

            days = data.get("days", [])
            if repeat == "daily":
                days = [0, 1, 2, 3, 4, 5, 6]
            elif repeat == "weekdays":
                days = [0, 1, 2, 3, 4]
            elif repeat == "weekends":
                days = [5, 6]
            elif repeat == "custom":
                days = sorted({int(d) for d in days if 0 <= int(d) <= 6})
                if not days:
                    raise ValueError("自定义重复请至少选择一天")
            else:
                days = []

            target_temp = data.get("target_temp")
            if action == "on_temp":
                target_temp = int(target_temp) if target_temp is not None else 42
                if not (30 <= target_temp <= 75):
                    raise ValueError("目标温度需在 30°C ~ 75°C 之间")
            else:
                target_temp = None

            sched_id = str(data.get("id") or "").strip()
            existing = None
            if sched_id:
                for item in self._state["schedules"]:
                    if item["id"] == sched_id:
                        existing = item
                        break

            if existing is None:
                sched_id = sched_id or uuid.uuid4().hex[:10]
                item = {
                    "id": sched_id,
                    "name": str(data.get("name") or "").strip() or f"{hour:02d}:{minute:02d} {'开启' if action != 'off' else '关闭'}",
                    "enabled": bool(data.get("enabled", True)),
                    "hour": hour,
                    "minute": minute,
                    "action": action,
                    "target_temp": target_temp,
                    "repeat": repeat,
                    "days": days,
                    "last_triggered_key": "",
                    "last_status": None,
                    "last_run_at": None,
                }
                self._state["schedules"].append(item)
            else:
                # Reset last_triggered_key if time changed so an edited schedule can fire today
                time_changed = existing["hour"] != hour or existing["minute"] != minute
                existing["name"] = str(data.get("name") or "").strip() or existing["name"]
                existing["enabled"] = bool(data.get("enabled", existing["enabled"]))
                existing["hour"] = hour
                existing["minute"] = minute
                existing["action"] = action
                existing["target_temp"] = target_temp
                existing["repeat"] = repeat
                existing["days"] = days
                if time_changed:
                    existing["last_triggered_key"] = ""
                item = existing

            self._save_unlocked()
            return copy.deepcopy(item)

    def toggle_schedule(self, sched_id: str, enabled: bool) -> dict[str, Any]:
        with self._lock:
            for item in self._state["schedules"]:
                if item["id"] == sched_id:
                    item["enabled"] = bool(enabled)
                    if enabled:
                        # Allow re-triggering if user explicitly re-enabled
                        item["last_triggered_key"] = ""
                    self._save_unlocked()
                    return copy.deepcopy(item)
            raise KeyError("定时任务不存在")

    def mark_schedule_triggered(
        self,
        sched_id: str,
        minute_key: str,
        success: bool,
        disable_after: bool = False,
    ) -> None:
        with self._lock:
            for item in self._state["schedules"]:
                if item["id"] == sched_id:
                    item["last_triggered_key"] = minute_key
                    item["last_status"] = "success" if success else "failed"
                    item["last_run_at"] = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
                    if disable_after:
                        item["enabled"] = False
                    self._save_unlocked()
                    return

    def delete_schedule(self, sched_id: str) -> bool:
        with self._lock:
            before = len(self._state["schedules"])
            self._state["schedules"] = [s for s in self._state["schedules"] if s["id"] != sched_id]
            if len(self._state["schedules"]) != before:
                self._save_unlocked()
                return True
            return False

    def get_countdown(self) -> dict[str, Any]:
        with self._lock:
            return copy.deepcopy(self._state["countdown"])

    def set_countdown(self, countdown: dict[str, Any]) -> dict[str, Any]:
        with self._lock:
            self._state["countdown"].update(countdown)
            self._save_unlocked()
            return copy.deepcopy(self._state["countdown"])

    def clear_countdown(self) -> dict[str, Any]:
        with self._lock:
            self._state["countdown"]["active"] = False
            self._state["countdown"]["target_ts"] = 0.0
            self._save_unlocked()
            return copy.deepcopy(self._state["countdown"])

    def add_log(
        self,
        source: str,
        action: str,
        mode: str,
        success: bool,
        message: str,
        latency_ms: int = 0,
    ) -> dict[str, Any]:
        with self._lock:
            entry = {
                "id": uuid.uuid4().hex[:8],
                "time": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
                "source": source,
                "action": action,
                "mode": mode,
                "success": success,
                "message": message,
                "latency_ms": latency_ms,
            }
            self._state["logs"].insert(0, entry)
            self._state["logs"] = self._state["logs"][:MAX_LOGS]
            self._save_unlocked()
            return entry

    def get_logs(self, limit: int = 50) -> list[dict[str, Any]]:
        with self._lock:
            return copy.deepcopy(self._state["logs"][:limit])

    def clear_logs(self) -> None:
        with self._lock:
            self._state["logs"] = []
            self._save_unlocked()
