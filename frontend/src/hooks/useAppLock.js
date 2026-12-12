import { useContext } from "react";
import { AppLockContext } from "../context/appLockContextObject";

export function useAppLock() {
  const context = useContext(AppLockContext);
  if (!context) {
    throw new Error("useAppLock must be used within an AppLockProvider");
  }
  return context;
}
