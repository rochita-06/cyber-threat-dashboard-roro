import React from "react";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { BrowserRouter, Route, Routes, Navigate } from "react-router-dom";
import { Toaster as Sonner } from "@/components/ui/sonner";
import { Toaster } from "@/components/ui/toaster";
import { TooltipProvider } from "@/components/ui/tooltip";
import { AppLayout } from "@/components/AppLayout";

import Dashboard from "./pages/Dashboard";
import ThreatFeeds from "./pages/ThreatFeeds";
import IOCSearch from "./pages/IOCSearch";
import ThreatHeatMap from "./pages/ThreatHeatMap";
import AttackMapping from "./pages/AttackMapping";
import ThreatPrediction from "./pages/ThreatPrediction";
import Reports from "./pages/Reports";
import AIChatbot from "./pages/AIChatbot";
import NotFound from "./pages/NotFound";
import LoginPage from "./pages/auth/Login";
import SignUpPage from "./pages/auth/SignUp";

const queryClient = new QueryClient();

function ProtectedRoute({ children }: { children: React.ReactNode }) {
  const isLoggedIn = localStorage.getItem("isLoggedIn") === "true";
  if (!isLoggedIn) return <Navigate to="/login" replace />;
  return <>{children}</>;
}

const App = () => (
  <QueryClientProvider client={queryClient}>
    <TooltipProvider>
      <Toaster />
      <Sonner />
      <BrowserRouter>
        <Routes>
          {/* Public */}
          <Route path="/login"  element={<LoginPage />} />
          <Route path="/signup" element={<SignUpPage />} />

          {/* Protected — all dashboard routes */}
          <Route
            element={
              <ProtectedRoute>
                <AppLayout />
              </ProtectedRoute>
            }
          >
            <Route path="/"               element={<Dashboard />} />
            <Route path="/threat-feeds"   element={<ThreatFeeds />} />
            <Route path="/ioc-search"     element={<IOCSearch />} />
            <Route path="/heat-map"       element={<ThreatHeatMap />} />
            <Route path="/attack-mapping" element={<AttackMapping />} />
            <Route path="/predictions"    element={<ThreatPrediction />} />
            <Route path="/reports"        element={<Reports />} />
            <Route path="/ai-assistant"   element={<AIChatbot />} />
          </Route>

          <Route path="*" element={<NotFound />} />
        </Routes>
      </BrowserRouter>
    </TooltipProvider>
  </QueryClientProvider>
);

export default App;