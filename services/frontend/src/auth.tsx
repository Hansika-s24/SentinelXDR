import { createContext, useContext, useState, type ReactNode } from 'react';
import { clearToken, getToken, login as apiLogin } from './api/client';

// Minimal auth context: holds whether a token exists and exposes login/logout.
interface AuthState {
  isAuthenticated: boolean;
  login: (username: string, password: string) => Promise<void>;
  logout: () => void;
}

const AuthContext = createContext<AuthState | null>(null);

export function AuthProvider({ children }: { children: ReactNode }) {
  const [isAuthenticated, setAuthenticated] = useState(() => Boolean(getToken()));

  const login = async (username: string, password: string) => {
    await apiLogin(username, password);
    setAuthenticated(true);
  };
  const logout = () => {
    clearToken();
    setAuthenticated(false);
  };

  return (
    <AuthContext.Provider value={{ isAuthenticated, login, logout }}>
      {children}
    </AuthContext.Provider>
  );
}

export function useAuth(): AuthState {
  const ctx = useContext(AuthContext);
  if (!ctx) throw new Error('useAuth must be used within AuthProvider');
  return ctx;
}
