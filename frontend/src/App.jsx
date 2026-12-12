import { BrowserRouter } from "react-router-dom";
import { AppLockProvider } from "./context/AppLockContext";
import { AuthProvider } from "./context/AuthContext";
import AppRoutes from "./routes/AppRoutes";

/**
 * Root React component wrapping router, Phase 2 AuthProvider, and Phase 3 AppLockProvider.
 */
export default function App() {
  return (
    <BrowserRouter>
      <AuthProvider>
        <AppLockProvider>
          <AppRoutes />
        </AppLockProvider>
      </AuthProvider>
    </BrowserRouter>
  );
}
