import mongoose from "mongoose";
import { runDeadMansSwitchTick } from "../services/deadMansSwitchSchedulerService.js";
import { runEmergencyAccessTick } from "../services/emergencyAccessService.js";

/**
 * Non-overlapping interval scheduler runner for Dead-Man's Switch deadline checks,
 * grace-period reminders, review initiation, tracked notification retries, and
 * Phase 7 emergency-access waiting-period sweeps.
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
      const now = new Date();
      await runDeadMansSwitchTick({ now });
      await runEmergencyAccessTick({ now });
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
