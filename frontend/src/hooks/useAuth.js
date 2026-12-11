import { useContext } from "react";
import { AuthContext } from "../context/authContextObject";

/**
 * Accesses the global authentication context.
 */
export function useAuth() {
  const context = useContext(AuthContext);
  if (!context) {
    throw new Error("useAuth must be used inside an AuthProvider");
  }
  return context;
}
