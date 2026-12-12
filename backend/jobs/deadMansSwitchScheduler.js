import mongoose from "mongoose";
import { runDeadMansSwitchTick } from "../services/deadMansSwitchSchedulerService.js";

/**
 * Non-overlapping interval scheduler runner for Dead-Man's Switch deadline checks,
 * grace-period reminders, review initiation, and tracked notification retries.
 * Safe to start alongside Express without external Redis/BullMQ dependencies.
 */
export function startDeadMansSwitchScheduler({
  intervalMs = 60_000,
  onError = (err) =>
    console.error("[DeadMansSwitchScheduler] Tick error:", err.message),
} = {}) {
  let stopped = false;
  let running = false;
  let timer = null;

  async function executeTick() {
    if (stopped || running) {
      return;
    }
    if (mongoose.connection.readyState !== 1) {
      scheduleNext();
      return;
    }

    running = true;
    try {
      await runDeadMansSwitchTick({ now: new Date() });
    } catch (error) {
      onError?.(error);
    } finally {
      running = false;
      scheduleNext();
    }
  }

  function scheduleNext() {
    if (stopped) {
      return;
    }
    timer = setTimeout(executeTick, intervalMs);
    timer.unref?.();
  }

  // Defer first sweep briefly after startup so indexes and HTTP listener finish warming
  timer = setTimeout(executeTick, Math.min(5000, intervalMs));
  timer.unref?.();

  return {
    stop() {
      stopped = true;
      if (timer) {
        clearTimeout(timer);
        timer = null;
      }
    },
    triggerNow: executeTick,
  };
}
