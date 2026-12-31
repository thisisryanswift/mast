import { useEffect } from "react";
import { BrowserRouter, Navigate, Outlet, Route, Routes, useLocation } from "react-router-dom";
import { Loader2 } from "lucide-react";
import { AuthProvider, useAuth } from "@/app/AuthContext";
import { ThemeProvider } from "@/app/ThemeContext";
import { StepUpProvider } from "@/app/StepUp";
import { Alert } from "@/components/ui/alert";
import { leaveSpa, pendingConsent, rememberConsent } from "@/lib/navigation";
import { SetupPage } from "@/routes/Setup";
import { LoginPage } from "@/routes/Login";
import { RegisterPage } from "@/routes/Register";
import { CliLoginPage } from "@/routes/CliLogin";
import { StepUpPage } from "@/routes/StepUpPage";
import { AppShell } from "@/routes/AppShell";
import { VaultsPage } from "@/routes/vaults/VaultsPage";
import { AllServicesPage, ServicesPage } from "@/routes/services/ServicesPage";
import { AgentsPage, GrantsPage } from "@/routes/agents/AgentsPage";
import { ApprovalsPage } from "@/routes/approvals/ApprovalsPage";
import { ApprovePage } from "@/routes/approvals/ApprovePage";
import { AuditPage } from "@/routes/audit/AuditPage";
import { BundlesPage } from "@/routes/bundles/BundlesPage";
import { UsersPage } from "@/routes/users/UsersPage";
import { AccountPage } from "@/routes/account/AccountPage";

/** Fail-closed route guard: uninitialized → /setup, unauthenticated → /login. */
function RequireAuth() {
  const { status, loading, error } = useAuth();
  const loc = useLocation();
  const authenticated = !!status?.authenticated;
  // Single sign-on always lands here; resume the page it started from.
  useEffect(() => {
    if (!authenticated) return;
    const consent = pendingConsent();
    rememberConsent(null);
    if (consent) leaveSpa(consent);
  }, [authenticated]);
  if (loading) {
    return (
      <div className="flex min-h-dvh items-center justify-center text-muted">
        <Loader2 className="h-5 w-5 animate-spin" aria-label="Loading" />
      </div>
    );
  }
  if (!status) {
    return (
      <div className="mx-auto mt-24 max-w-md px-4">
        <Alert tone="danger" title="Cannot reach MAST">{error ?? "Unknown error"}</Alert>
      </div>
    );
  }
  if (!status.initialized) return <Navigate to="/setup" replace />;
  if (!status.authenticated) return <Navigate to="/login" replace state={{ from: loc.pathname + loc.search }} />;
  return <Outlet />;
}

function StepUpBridge({ children }: { children: React.ReactNode }) {
  const { setStepUpValidUntil } = useAuth();
  return <StepUpProvider onStepUp={setStepUpValidUntil}>{children}</StepUpProvider>;
}

export function AppRoutes() {
  return (
    <Routes>
      <Route path="/setup" element={<SetupPage />} />
      <Route path="/login" element={<LoginPage />} />
      <Route path="/register" element={<RegisterPage />} />
      <Route element={<RequireAuth />}>
        <Route path="/cli-login" element={<CliLoginPage />} />
        <Route path="/step-up" element={<StepUpPage />} />
        <Route element={<AppShell />}>
          <Route index element={<Navigate to="/approvals" replace />} />
          <Route path="/services" element={<AllServicesPage />} />
          <Route path="/vaults" element={<VaultsPage />} />
          <Route path="/vaults/:slug/services" element={<ServicesPage />} />
          <Route path="/agents" element={<AgentsPage />} />
          <Route path="/grants" element={<GrantsPage />} />
          <Route path="/approvals" element={<ApprovalsPage />} />
          <Route path="/approve/:id" element={<ApprovePage />} />
          <Route path="/audit" element={<AuditPage />} />
          <Route path="/bundles" element={<BundlesPage />} />
          <Route path="/users" element={<UsersPage />} />
          <Route path="/account" element={<AccountPage />} />
        </Route>
      </Route>
      <Route path="*" element={<Navigate to="/" replace />} />
    </Routes>
  );
}

export function App() {
  return (
    <ThemeProvider>
      <BrowserRouter>
      <AuthProvider>
        <StepUpBridge>
          <AppRoutes />
        </StepUpBridge>
      </AuthProvider>
    </BrowserRouter>
    </ThemeProvider>
  );
}
