import React, { useState } from 'react';
import { Link } from 'react-router-dom';
import { ArrowLeft, CheckCircle2, Settings as SettingsIcon } from 'lucide-react';
import { api } from '../api/client';
import { Layout } from '../components/Layout';
import { useAuth } from '../context/AuthContext';

export function SettingsPage() {
  const { settings, setSettings, systemStatus } = useAuth();
  const [preferredMode, setPreferredMode] = useState<'demo' | 'live'>(settings?.preferred_mode || 'demo');
  const [defaultStandards, setDefaultStandards] = useState<string[]>(
    settings?.default_standards || ['ISO27001', 'NIST_CSF', 'SOC2']
  );
  const [includeMl, setIncludeMl] = useState<boolean>(settings?.include_ml_detection ?? true);
  const [saving, setSaving] = useState(false);
  const [savedMsg, setSavedMsg] = useState('');

  const toggleStandard = (id: string) => {
    setDefaultStandards((prev) =>
      prev.includes(id) ? (prev.length > 1 ? prev.filter((s) => s !== id) : prev) : [...prev, id]
    );
  };

  const handleSave = async (e: React.FormEvent) => {
    e.preventDefault();
    setSavedMsg('');
    setSaving(true);
    try {
      const res = await api.updateSettings({
        preferred_mode: preferredMode,
        default_standards: defaultStandards,
        include_ml_detection: includeMl,
      });
      setSettings(res.settings);
      setSavedMsg('Preferences saved to SQLite.');
    } finally {
      setSaving(false);
    }
  };

  return (
    <Layout>
      <div className="max-w-2xl mx-auto space-y-6">
        <div>
          <Link to="/dashboard" className="inline-flex items-center gap-1.5 text-xs font-bold text-[#5D688A] hover:text-[#222D50] mb-2">
            <ArrowLeft className="w-3.5 h-3.5" /> Back to Command Centre
          </Link>
          <div className="flex items-center gap-3">
            <div className="w-11 h-11 rounded-2xl bg-[#E5EEFF] flex items-center justify-center">
              <SettingsIcon className="w-5 h-5 text-[#222D50]" />
            </div>
            <div>
              <h1 className="text-2xl font-extrabold text-[#222D50]">Platform Settings</h1>
              <p className="text-sm text-[#5D688A]">Configure execution mode, ML defaults, and compliance frameworks.</p>
            </div>
          </div>
        </div>

        <form onSubmit={handleSave} className="cg-card p-6 space-y-5">
          {savedMsg && (
            <div className="px-4 py-3 rounded-xl bg-[#DDF5F0] text-[#115E59] text-sm font-semibold flex items-center gap-2">
              <CheckCircle2 className="w-4 h-4" />
              <span>{savedMsg}</span>
            </div>
          )}

          <div>
            <label className="block text-xs font-bold uppercase tracking-wider text-[#5D688A] mb-2">
              Preferred AI Execution Mode
            </label>
            <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
              <button
                type="button"
                onClick={() => setPreferredMode('demo')}
                className={`p-4 rounded-2xl border text-left transition-colors ${
                  preferredMode === 'demo'
                    ? 'bg-[#E6EBFF] border-[#222D50]'
                    : 'bg-[#F0F2FA] border-transparent'
                }`}
              >
                <div className="font-bold text-sm text-[#222D50]">Demo Mode (Offline TF-IDF)</div>
                <div className="text-xs text-[#5D688A] mt-1">
                  Free, deterministic templates &amp; TF-IDF RAG retrieval with zero external API keys.
                </div>
              </button>
              <button
                type="button"
                onClick={() => setPreferredMode('live')}
                className={`p-4 rounded-2xl border text-left transition-colors ${
                  preferredMode === 'live'
                    ? 'bg-[#DDF5F0] border-[#115E59]'
                    : 'bg-[#F0F2FA] border-transparent'
                }`}
              >
                <div className="font-bold text-sm text-[#222D50]">Live Mode (LanceDB + OpenRouter)</div>
                <div className="text-xs text-[#5D688A] mt-1">
                  {systemStatus?.openrouter_configured
                    ? 'OPENROUTER_API_KEY detected! Uses real embeddings and LLM synthesis.'
                    : 'Requires OPENROUTER_API_KEY in .env (auto-falls back to demo if unset).'}
                </div>
              </button>
            </div>
          </div>

          <div>
            <label className="block text-xs font-bold uppercase tracking-wider text-[#5D688A] mb-2">
              Default Compliance Frameworks
            </label>
            <div className="flex flex-wrap gap-2.5">
              {['ISO27001', 'NIST_CSF', 'SOC2'].map((std) => {
                const active = defaultStandards.includes(std);
                return (
                  <button
                    key={std}
                    type="button"
                    onClick={() => toggleStandard(std)}
                    className={`px-4 py-2 rounded-xl text-xs font-bold border ${
                      active ? 'bg-[#FFF0DC] border-[#FCD34D] text-[#222D50]' : 'bg-[#F0F2FA] border-transparent text-[#5D688A]'
                    }`}
                  >
                    {active ? '✓ ' : ''}
                    {std}
                  </button>
                );
              })}
            </div>
          </div>

          <label className="flex items-center gap-2.5 text-sm font-medium text-[#222D50] cursor-pointer">
            <input
              type="checkbox"
              checked={includeMl}
              onChange={(e) => setIncludeMl(e.target.checked)}
              className="w-4 h-4 accent-[#222D50]"
            />
            <span>Enable scikit-learn ML anomaly detection by default</span>
          </label>

          <button
            type="submit"
            disabled={saving}
            className="px-6 py-2.5 rounded-xl bg-[#222D50] text-white font-semibold text-sm hover:bg-[#2d3b68]"
          >
            {saving ? 'Saving...' : 'Save Settings'}
          </button>
        </form>
      </div>
    </Layout>
  );
}
