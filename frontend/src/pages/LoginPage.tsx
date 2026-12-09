import React, { useState } from 'react';
import { Link, useLocation, useNavigate } from 'react-router-dom';
import { Lock, Mail, Shield } from 'lucide-react';
import { Layout } from '../components/Layout';
import { useAuth } from '../context/AuthContext';

export function LoginPage() {
  const { login } = useAuth();
  const navigate = useNavigate();
  const location = useLocation();
  const from = (location.state as { from?: string } | null)?.from || '/dashboard';

  const [email, setEmail] = useState('');
  const [password, setPassword] = useState('');
  const [error, setError] = useState('');
  const [submitting, setSubmitting] = useState(false);

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setError('');
    setSubmitting(true);
    try {
      await login(email, password);
      navigate(from, { replace: true });
    } catch (err: any) {
      setError(err.message || 'Login failed.');
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <Layout>
      <div className="max-w-md mx-auto py-8">
        <div className="cg-card p-8">
          <div className="flex items-center gap-3 mb-6">
            <div className="w-11 h-11 rounded-2xl bg-[#E6EBFF] flex items-center justify-center">
              <Shield className="w-5 h-5 text-[#222D50]" />
            </div>
            <div>
              <h1 className="text-xl font-extrabold text-[#222D50]">Welcome back</h1>
              <p className="text-xs text-[#5D688A]">Sign in to your CyberGuard AI Command Centre</p>
            </div>
          </div>

          {error && (
            <div className="mb-4 px-4 py-3 rounded-xl bg-[#FCE7ED] text-[#9D174D] text-sm font-medium">
              {error}
            </div>
          )}

          <form onSubmit={handleSubmit} className="space-y-4">
            <div>
              <label className="block text-xs font-bold uppercase tracking-wider text-[#5D688A] mb-1.5">
                Email Address
              </label>
              <div className="relative">
                <Mail className="w-4 h-4 text-[#5D688A] absolute left-3.5 top-3.5" />
                <input
                  type="email"
                  required
                  value={email}
                  onChange={(e) => setEmail(e.target.value)}
                  placeholder="analyst@cyberguard.ai"
                  className="w-full pl-10 pr-4 py-2.5 rounded-xl bg-[#F0F2FA] border border-[#222D50]/10 text-sm text-[#222D50] focus:outline-none focus:ring-2 focus:ring-[#222D50]/30"
                />
              </div>
            </div>

            <div>
              <label className="block text-xs font-bold uppercase tracking-wider text-[#5D688A] mb-1.5">
                Password
              </label>
              <div className="relative">
                <Lock className="w-4 h-4 text-[#5D688A] absolute left-3.5 top-3.5" />
                <input
                  type="password"
                  required
                  value={password}
                  onChange={(e) => setPassword(e.target.value)}
                  placeholder="••••••••"
                  className="w-full pl-10 pr-4 py-2.5 rounded-xl bg-[#F0F2FA] border border-[#222D50]/10 text-sm text-[#222D50] focus:outline-none focus:ring-2 focus:ring-[#222D50]/30"
                />
              </div>
            </div>

            <button
              type="submit"
              disabled={submitting}
              className="w-full py-3 rounded-xl bg-[#222D50] text-white font-bold text-sm hover:bg-[#2d3b68] transition-colors disabled:opacity-60"
            >
              {submitting ? 'Signing in...' : 'Log In'}
            </button>
          </form>

          <p className="mt-5 text-center text-xs text-[#5D688A]">
            New to CyberGuard AI?{' '}
            <Link to="/signup" className="font-bold text-[#222D50] hover:underline">
              Create an account
            </Link>
          </p>
        </div>
      </div>
    </Layout>
  );
}
