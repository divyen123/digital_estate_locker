import { useContext } from "react";
import { VaultContext } from "../context/vaultContextObject";

export function useVault() {
  const context = useContext(VaultContext);
  if (!context) {
    throw new Error("useVault must be used within a VaultProvider");
  }
  return context;
}
