import React from 'react';
import { Navigate, useLocation } from 'react-router-dom';
import { useAuth } from '../context/AuthContext';

export function ProtectedRoute({ children }: { children: React.ReactNode }) {
  const { user, loading } = useAuth();
  const location = useLocation();

  if (loading) {
    return (
      <div className="min-h-screen bg-[#F0F2FA] flex items-center justify-center">
        <div className="cg-card px-8 py-6 text-center">
          <div className="w-8 h-8 rounded-full border-2 border-[#222D50] border-t-transparent animate-spin mx-auto mb-3" />
          <p className="text-sm font-semibold text-[#222D50]">Verifying session...</p>
        </div>
      </div>
    );
  }

  if (!user) {
    return <Navigate to="/login" state={{ from: location.pathname }} replace />;
  }

  return <>{children}</>;
}
