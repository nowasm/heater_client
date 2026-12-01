"""Minute-precise background scheduler and countdown runner for the water heater."""

from __future__ import annotations

import threading
import time
from datetime import datetime, timedelta
from typing import Any

from storage import StateStore
from tuya_protocol import HeaterController


class HeaterScheduler:
    """Checks schedules and countdowns every second for minute-exact triggers."""

    def __init__(self, store: StateStore, controller: HeaterController) -> None:
        self.store = store
        self.controller = controller
        self._stop_event = threading.Event()
        self._thread: threading.Thread | None = None
        self._in_flight: set[str] = set()
        self._in_flight_lock = threading.Lock()

    def start(self) -> None:
        if self._thread and self._thread.is_alive():
            return
        self._stop_event.clear()
        self._thread = threading.Thread(target=self._loop, name="heater-scheduler", daemon=True)
        self._thread.start()

    def stop(self) -> None:
        self._stop_event.set()
        if self._thread:
            self._thread.join(timeout=3.0)

    def _loop(self) -> None:
        while not self._stop_event.is_set():
            try:
                self._tick()
            except Exception as exc:
                self.store.add_log("scheduler", "调度器异常", "system", False, str(exc), 0)
            self._stop_event.wait(1.0)

    def _tick(self) -> None:
        now = datetime.now()
        minute_key = now.strftime("%Y-%m-%d %H:%M")
        weekday = now.weekday()  # 0=Mon .. 6=Sun

        # 1. Check minute-precise schedules
        for sched in self.store.list_schedules():
            if not sched.get("enabled"):
                continue
            if int(sched.get("hour", -1)) != now.hour or int(sched.get("minute", -1)) != now.minute:
                continue
            if sched.get("last_triggered_key") == minute_key:
                continue

            repeat = sched.get("repeat", "daily")
            if repeat != "once":
                days = sched.get("days") or []
                if weekday not in days:
                    continue

            sched_id = sched["id"]
            with self._in_flight_lock:
                if sched_id in self._in_flight:
                    continue
                self._in_flight.add(sched_id)

            # Dispatch execution in worker thread so retries never block the scheduler loop
            threading.Thread(
                target=self._run_schedule,
                args=(sched, minute_key),
                daemon=True,
            ).start()

        # 2. Check active countdown
        cd = self.store.get_countdown()
        if cd.get("active") and float(cd.get("target_ts") or 0) > 0:
            if time.time() >= float(cd["target_ts"]):
                with self._in_flight_lock:
                    if "__countdown__" not in self._in_flight:
                        self._in_flight.add("__countdown__")
                        self.store.clear_countdown()
                        threading.Thread(
                            target=self._run_countdown,
                            args=(cd,),
                            daemon=True,
                        ).start()

    def _execute_with_retry(
        self,
        action: str,
        target_temp: int | None,
        source: str,
        max_attempts: int = 3,
    ) -> bool:
        for attempt in range(1, max_attempts + 1):
            try:
                self.controller.execute_action(action, target_temp=target_temp, source=source)
                return True
            except Exception:
                if attempt < max_attempts and not self._stop_event.is_set():
                    time.sleep(3.0)
        return False

    def _run_schedule(self, sched: dict[str, Any], minute_key: str) -> None:
        sched_id = sched["id"]
        try:
            action = sched.get("action", "on")
            target_temp = sched.get("target_temp")
            name = sched.get("name") or f"{sched['hour']:02d}:{sched['minute']:02d}"
            ok = self._execute_with_retry(
                action=action,
                target_temp=target_temp,
                source=f"定时[{name}]",
                max_attempts=3,
            )
            self.store.mark_schedule_triggered(
                sched_id=sched_id,
                minute_key=minute_key,
                success=ok,
                disable_after=(sched.get("repeat") == "once"),
            )
        finally:
            with self._in_flight_lock:
                self._in_flight.discard(sched_id)

    def _run_countdown(self, cd: dict[str, Any]) -> None:
        try:
            self._execute_with_retry(
                action=cd.get("action", "off"),
                target_temp=cd.get("target_temp"),
                source=f"倒计时({cd.get('duration_minutes')}分钟)",
                max_attempts=3,
            )
        finally:
            with self._in_flight_lock:
                self._in_flight.discard("__countdown__")

    def get_next_upcoming(self) -> dict[str, Any] | None:
        """Compute the closest upcoming enabled schedule or active countdown."""
        now = datetime.now()
        best_dt: datetime | None = None
        best_info: dict[str, Any] | None = None

        # Check active countdown
        cd = self.store.get_countdown()
        if cd.get("active") and float(cd.get("target_ts") or 0) > time.time():
            dt = datetime.fromtimestamp(float(cd["target_ts"]))
            best_dt = dt
            best_info = {
                "type": "countdown",
                "name": f"倒计时 {cd.get('duration_minutes')} 分钟",
                "action": cd.get("action", "off"),
                "target_temp": cd.get("target_temp"),
                "run_at": dt.strftime("%Y-%m-%d %H:%M:%S"),
                "in_seconds": max(0, int((dt - now).total_seconds())),
            }

        # Check enabled schedules over next 7 days
        for sched in self.store.list_schedules():
            if not sched.get("enabled"):
                continue
            hour = int(sched["hour"])
            minute = int(sched["minute"])
            repeat = sched.get("repeat", "daily")
            days = set(sched.get("days") or [])

            for offset in range(8):
                cand_date = (now + timedelta(days=offset)).date()
                cand_dt = datetime(cand_date.year, cand_date.month, cand_date.day, hour, minute, 0)
                if cand_dt <= now:
                    continue
                if repeat != "once" and cand_dt.weekday() not in days:
                    continue
                if best_dt is None or cand_dt < best_dt:
                    best_dt = cand_dt
                    best_info = {
                        "type": "schedule",
                        "id": sched["id"],
                        "name": sched.get("name"),
                        "action": sched.get("action"),
                        "target_temp": sched.get("target_temp"),
                        "run_at": cand_dt.strftime("%Y-%m-%d %H:%M"),
                        "in_seconds": max(0, int((cand_dt - now).total_seconds())),
                    }
                break

        return best_info
