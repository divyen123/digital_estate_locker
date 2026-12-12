import { BrowserRouter } from "react-router-dom";
import { AppLockProvider } from "./context/AppLockContext";
import { AuthProvider } from "./context/AuthContext";
import { VaultProvider } from "./context/VaultContext";
import AppRoutes from "./routes/AppRoutes";

/**
 * Root React component wrapping router, Phase 2 AuthProvider, Phase 3 AppLockProvider,
 * and Phase 4 VaultProvider.
 */
export default function App() {
  return (
    <BrowserRouter>
      <AuthProvider>
        <AppLockProvider>
          <VaultProvider>
            <AppRoutes />
          </VaultProvider>
        </AppLockProvider>
      </AuthProvider>
    </BrowserRouter>
  );
}
