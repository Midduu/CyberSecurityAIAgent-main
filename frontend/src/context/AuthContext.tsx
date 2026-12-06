import React, { createContext, useCallback, useContext, useEffect, useState } from 'react';
import { api, getStoredToken, setStoredToken } from '../api/client';
import type { SystemStatus, User, UserSettings } from '../types';

interface AuthContextValue {
  user: User | null;
  settings: UserSettings | null;
  systemStatus: SystemStatus | null;
  loading: boolean;
  login: (email: string, password: string) => Promise<void>;
  signup: (payload: {
    full_name: string;
    email: string;
    password: string;
    role: string;
    organization: string;
  }) => Promise<void>;
  logout: () => Promise<void>;
  refreshUser: () => Promise<void>;
  setUser: React.Dispatch<React.SetStateAction<User | null>>;
  setSettings: React.Dispatch<React.SetStateAction<UserSettings | null>>;
}

const AuthContext = createContext<AuthContextValue | undefined>(undefined);

export function AuthProvider({ children }: { children: React.ReactNode }) {
  const [user, setUser] = useState<User | null>(null);
  const [settings, setSettings] = useState<UserSettings | null>(null);
  const [systemStatus, setSystemStatus] = useState<SystemStatus | null>(null);
  const [loading, setLoading] = useState(true);

  const refreshUser = useCallback(async () => {
    try {
      const statusData = await api.systemStatus().catch(() => null);
      if (statusData) setSystemStatus(statusData);

      if (!getStoredToken()) {
        // Still try cookie-based /api/auth/me in case HttpOnly cookie is present
        try {
          const meData = await api.me();
          setUser(meData.user);
          setSettings(meData.settings);
          return;
        } catch {
          setUser(null);
          setSettings(null);
          return;
        }
      }
      const meData = await api.me();
      setUser(meData.user);
      setSettings(meData.settings);
    } catch {
      setStoredToken(null);
      setUser(null);
      setSettings(null);
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    refreshUser();
  }, [refreshUser]);

  const login = async (email: string, password: string) => {
    const res = await api.login({ email, password });
    setStoredToken(res.token);
    setUser(res.user);
    setSettings(res.settings);
  };

  const signup = async (payload: {
    full_name: string;
    email: string;
    password: string;
    role: string;
    organization: string;
  }) => {
    const res = await api.signup(payload);
    setStoredToken(res.token);
    setUser(res.user);
    setSettings(res.settings);
  };

  const logout = async () => {
    try {
      await api.logout();
    } finally {
      setStoredToken(null);
      setUser(null);
      setSettings(null);
    }
  };

  return (
    <AuthContext.Provider
      value={{
        user,
        settings,
        systemStatus,
        loading,
        login,
        signup,
        logout,
        refreshUser,
        setUser,
        setSettings,
      }}
    >
      {children}
    </AuthContext.Provider>
  );
}

export function useAuth() {
  const ctx = useContext(AuthContext);
  if (!ctx) throw new Error('useAuth must be used inside AuthProvider');
  return ctx;
}
