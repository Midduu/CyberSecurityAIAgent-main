import React, { useState } from 'react';
import { Link, useNavigate } from 'react-router-dom';
import { Building2, Lock, Mail, Shield, User } from 'lucide-react';
import { Layout } from '../components/Layout';
import { useAuth } from '../context/AuthContext';

export function SignupPage() {
  const { signup } = useAuth();
  const navigate = useNavigate();

  const [fullName, setFullName] = useState('');
  const [email, setEmail] = useState('');
  const [password, setPassword] = useState('');
  const [role, setRole] = useState('Security Analyst');
  const [organization, setOrganization] = useState('CyberGuard SOC');
  const [error, setError] = useState('');
  const [submitting, setSubmitting] = useState(false);

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setError('');
    setSubmitting(true);
    try {
      await signup({
        full_name: fullName,
        email,
        password,
        role,
        organization,
      });
      navigate('/dashboard', { replace: true });
    } catch (err: any) {
      setError(err.message || 'Sign up failed.');
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <Layout>
      <div className="max-w-lg mx-auto py-6">
        <div className="cg-card p-8">
          <div className="flex items-center gap-3 mb-6">
            <div className="w-11 h-11 rounded-2xl bg-[#DDF5F0] flex items-center justify-center">
              <Shield className="w-5 h-5 text-[#222D50]" />
            </div>
            <div>
              <h1 className="text-xl font-extrabold text-[#222D50]">Create Analyst Account</h1>
              <p className="text-xs text-[#5D688A]">Access all 5 specialized AI cybersecurity workspaces</p>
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
                Full Name
              </label>
              <div className="relative">
                <User className="w-4 h-4 text-[#5D688A] absolute left-3.5 top-3.5" />
                <input
                  type="text"
                  required
                  minLength={2}
                  value={fullName}
                  onChange={(e) => setFullName(e.target.value)}
                  placeholder="Madiha Kulsum"
                  className="w-full pl-10 pr-4 py-2.5 rounded-xl bg-[#F0F2FA] border border-[#222D50]/10 text-sm text-[#222D50] focus:outline-none focus:ring-2 focus:ring-[#222D50]/30"
                />
              </div>
            </div>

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
                Password (min 6 characters)
              </label>
              <div className="relative">
                <Lock className="w-4 h-4 text-[#5D688A] absolute left-3.5 top-3.5" />
                <input
                  type="password"
                  required
                  minLength={6}
                  value={password}
                  onChange={(e) => setPassword(e.target.value)}
                  placeholder="••••••••"
                  className="w-full pl-10 pr-4 py-2.5 rounded-xl bg-[#F0F2FA] border border-[#222D50]/10 text-sm text-[#222D50] focus:outline-none focus:ring-2 focus:ring-[#222D50]/30"
                />
              </div>
            </div>

            <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
              <div>
                <label className="block text-xs font-bold uppercase tracking-wider text-[#5D688A] mb-1.5">
                  Role
                </label>
                <input
                  type="text"
                  value={role}
                  onChange={(e) => setRole(e.target.value)}
                  className="w-full px-3.5 py-2.5 rounded-xl bg-[#F0F2FA] border border-[#222D50]/10 text-sm text-[#222D50]"
                />
              </div>
              <div>
                <label className="block text-xs font-bold uppercase tracking-wider text-[#5D688A] mb-1.5">
                  Organization
                </label>
                <div className="relative">
                  <Building2 className="w-4 h-4 text-[#5D688A] absolute left-3 top-3" />
                  <input
                    type="text"
                    value={organization}
                    onChange={(e) => setOrganization(e.target.value)}
                    className="w-full pl-9 pr-3.5 py-2.5 rounded-xl bg-[#F0F2FA] border border-[#222D50]/10 text-sm text-[#222D50]"
                  />
                </div>
              </div>
            </div>

            <button
              type="submit"
              disabled={submitting}
              className="w-full py-3 rounded-xl bg-[#222D50] text-white font-bold text-sm hover:bg-[#2d3b68] transition-colors disabled:opacity-60"
            >
              {submitting ? 'Creating Account...' : 'Sign Up & Launch Command Centre'}
            </button>
          </form>

          <p className="mt-5 text-center text-xs text-[#5D688A]">
            Already registered?{' '}
            <Link to="/login" className="font-bold text-[#222D50] hover:underline">
              Log In
            </Link>
          </p>
        </div>
      </div>
    </Layout>
  );
}
