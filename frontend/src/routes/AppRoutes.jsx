import { Route, Routes } from "react-router-dom";
import MainLayout from "../layouts/MainLayout";
import AppLockGate from "../components/AppLockGate";
import VaultAccessGate from "../components/VaultAccessGate";
import ActiveSessionsPage from "../pages/ActiveSessionsPage";
import AppLockSettingsPage from "../pages/AppLockSettingsPage";
import AssetDetailPage from "../pages/AssetDetailPage";
import AssetFormPage from "../pages/AssetFormPage";
import ContactDetailPage from "../pages/ContactDetailPage";
import DashboardPage from "../pages/DashboardPage";
import DeadMansSwitchPage from "../pages/DeadMansSwitchPage";
import EmergencyAccessDetailPage from "../pages/EmergencyAccessDetailPage";
import EmergencyAccessHubPage from "../pages/EmergencyAccessHubPage";
import EmergencyAccessSettingsPage from "../pages/EmergencyAccessSettingsPage";
import EmergencyReviewDetailPage from "../pages/EmergencyReviewDetailPage";
import EmergencyReviewsPage from "../pages/EmergencyReviewsPage";
import ForgotPasswordPage from "../pages/ForgotPasswordPage";
import InvitationResponsePage from "../pages/InvitationResponsePage";
import InviteContactPage from "../pages/InviteContactPage";
import LandingPage from "../pages/LandingPage";
import LoginPage from "../pages/LoginPage";
import NotFoundPage from "../pages/NotFoundPage";
import RecipientKeyPage from "../pages/RecipientKeyPage";
import RecoverySharingPage from "../pages/RecoverySharingPage";
import RegisterPage from "../pages/RegisterPage";
import ResetPasswordPage from "../pages/ResetPasswordPage";
import SecuritySettingsPage from "../pages/SecuritySettingsPage";
import TrustedContactsPage from "../pages/TrustedContactsPage";
import TrustedDevicesPage from "../pages/TrustedDevicesPage";
import VaultDashboardPage from "../pages/VaultDashboardPage";
import VaultSettingsPage from "../pages/VaultSettingsPage";
import VerifyDevicePage from "../pages/VerifyDevicePage";
import VerifyEmailPage from "../pages/VerifyEmailPage";
import ProtectedRoute from "./ProtectedRoute";
import PublicOnlyRoute from "./PublicOnlyRoute";

/**
 * Top-level client route table separating public authentication screens
 * from session-protected account governance pages.
 */
export default function AppRoutes() {
  return (
    <MainLayout>
      <Routes>
        <Route path="/" element={<LandingPage />} />
        <Route
          path="/login"
          element={
            <PublicOnlyRoute>
              <LoginPage />
            </PublicOnlyRoute>
          }
        />
        <Route
          path="/register"
          element={
            <PublicOnlyRoute>
              <RegisterPage />
            </PublicOnlyRoute>
          }
        />
        <Route path="/verify-email" element={<VerifyEmailPage />} />
        <Route path="/verify-device" element={<VerifyDevicePage />} />
        <Route path="/forgot-password" element={<ForgotPasswordPage />} />
        <Route path="/reset-password" element={<ResetPasswordPage />} />

        <Route
          path="/dashboard"
          element={
            <ProtectedRoute>
              <AppLockGate>
                <DashboardPage />
              </AppLockGate>
            </ProtectedRoute>
          }
        />
        <Route
          path="/security"
          element={
            <ProtectedRoute>
              <AppLockGate>
                <SecuritySettingsPage />
              </AppLockGate>
            </ProtectedRoute>
          }
        />
        <Route
          path="/security/app-lock"
          element={
            <ProtectedRoute>
              <AppLockGate>
                <AppLockSettingsPage />
              </AppLockGate>
            </ProtectedRoute>
          }
        />
        <Route
          path="/security/sessions"
          element={
            <ProtectedRoute>
              <AppLockGate>
                <ActiveSessionsPage />
              </AppLockGate>
            </ProtectedRoute>
          }
        />
        <Route
          path="/security/devices"
          element={
            <ProtectedRoute>
              <AppLockGate>
                <TrustedDevicesPage />
              </AppLockGate>
            </ProtectedRoute>
          }
        />

        <Route
          path="/vault"
          element={
            <ProtectedRoute>
              <AppLockGate>
                <VaultAccessGate>
                  <VaultDashboardPage />
                </VaultAccessGate>
              </AppLockGate>
            </ProtectedRoute>
          }
        />
        <Route
          path="/vault/assets"
          element={
            <ProtectedRoute>
              <AppLockGate>
                <VaultAccessGate>
                  <VaultDashboardPage />
                </VaultAccessGate>
              </AppLockGate>
            </ProtectedRoute>
          }
        />
        <Route
          path="/vault/assets/new"
          element={
            <ProtectedRoute>
              <AppLockGate>
                <VaultAccessGate>
                  <AssetFormPage mode="create" />
                </VaultAccessGate>
              </AppLockGate>
            </ProtectedRoute>
          }
        />
        <Route
          path="/vault/assets/:assetId"
          element={
            <ProtectedRoute>
              <AppLockGate>
                <VaultAccessGate>
                  <AssetDetailPage />
                </VaultAccessGate>
              </AppLockGate>
            </ProtectedRoute>
          }
        />
        <Route
          path="/vault/assets/:assetId/edit"
          element={
            <ProtectedRoute>
              <AppLockGate>
                <VaultAccessGate>
                  <AssetFormPage mode="edit" />
                </VaultAccessGate>
              </AppLockGate>
            </ProtectedRoute>
          }
        />
        <Route
          path="/vault/settings"
          element={
            <ProtectedRoute>
              <AppLockGate>
                <VaultAccessGate>
                  <VaultSettingsPage />
                </VaultAccessGate>
              </AppLockGate>
            </ProtectedRoute>
          }
        />

        <Route
          path="/invitations/respond"
          element={
            <ProtectedRoute>
              <AppLockGate>
                <InvitationResponsePage />
              </AppLockGate>
            </ProtectedRoute>
          }
        />
        <Route
          path="/recovery-key"
          element={
            <ProtectedRoute>
              <AppLockGate>
                <RecipientKeyPage />
              </AppLockGate>
            </ProtectedRoute>
          }
        />
        <Route
          path="/contacts"
          element={
            <ProtectedRoute>
              <AppLockGate>
                <TrustedContactsPage />
              </AppLockGate>
            </ProtectedRoute>
          }
        />
        <Route
          path="/contacts/invite"
          element={
            <ProtectedRoute>
              <AppLockGate>
                <InviteContactPage />
              </AppLockGate>
            </ProtectedRoute>
          }
        />
        <Route
          path="/contacts/:contactId"
          element={
            <ProtectedRoute>
              <AppLockGate>
                <VaultAccessGate>
                  <ContactDetailPage />
                </VaultAccessGate>
              </AppLockGate>
            </ProtectedRoute>
          }
        />
        <Route
          path="/recovery"
          element={
            <ProtectedRoute>
              <AppLockGate>
                <VaultAccessGate>
                  <RecoverySharingPage />
                </VaultAccessGate>
              </AppLockGate>
            </ProtectedRoute>
          }
        />

        <Route
          path="/dead-mans-switch"
          element={
            <ProtectedRoute>
              <AppLockGate>
                <DeadMansSwitchPage />
              </AppLockGate>
            </ProtectedRoute>
          }
        />
        <Route
          path="/emergency-review"
          element={
            <ProtectedRoute>
              <AppLockGate>
                <EmergencyReviewsPage />
              </AppLockGate>
            </ProtectedRoute>
          }
        />
        <Route
          path="/emergency-review/:reviewId"
          element={
            <ProtectedRoute>
              <AppLockGate>
                <EmergencyReviewDetailPage />
              </AppLockGate>
            </ProtectedRoute>
          }
        />
        <Route
          path="/emergency-access"
          element={
            <ProtectedRoute>
              <AppLockGate>
                <EmergencyAccessHubPage />
              </AppLockGate>
            </ProtectedRoute>
          }
        />
        <Route
          path="/emergency-access/settings"
          element={
            <ProtectedRoute>
              <AppLockGate>
                <VaultAccessGate>
                  <EmergencyAccessSettingsPage />
                </VaultAccessGate>
              </AppLockGate>
            </ProtectedRoute>
          }
        />
        <Route
          path="/emergency-access/requests/:requestId"
          element={
            <ProtectedRoute>
              <AppLockGate>
                <EmergencyAccessDetailPage />
              </AppLockGate>
            </ProtectedRoute>
          }
        />

        <Route path="*" element={<NotFoundPage />} />
      </Routes>
    </MainLayout>
  );
}
