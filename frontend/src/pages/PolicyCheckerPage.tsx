import React, { useEffect, useState } from 'react';
import { Link, useSearchParams } from 'react-router-dom';
import { AlertCircle, ArrowLeft, Play, Scale } from 'lucide-react';
import { api } from '../api/client';
import { Layout } from '../components/Layout';
import { useAuth } from '../context/AuthContext';
import type { ScanSummaryItem } from '../types';

const ALL_STANDARDS = [
  { id: 'ISO27001', label: 'ISO/IEC 27001:2022' },
  { id: 'NIST_CSF', label: 'NIST CSF 2.0' },
  { id: 'SOC2', label: 'SOC 2 Trust Services Criteria' },
];

export function PolicyCheckerPage() {
  const [searchParams] = useSearchParams();
  const { settings } = useAuth();

  const [selectedStandards, setSelectedStandards] = useState<string[]>(
    settings?.default_standards || ['ISO27001', 'NIST_CSF', 'SOC2']
  );
  const [scanId, setScanId] = useState(searchParams.get('scanId') || '');
  const [customFinding, setCustomFinding] = useState('');
  const [recentScans, setRecentScans] = useState<ScanSummaryItem[]>([]);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState('');
  const [result, setResult] = useState<any>(null);

  useEffect(() => {
    api.scans(15).then((res) => setRecentScans(res.scans)).catch(() => {});
  }, []);

  const toggleStandard = (id: string) => {
    setSelectedStandards((prev) =>
      prev.includes(id) ? (prev.length > 1 ? prev.filter((s) => s !== id) : prev) : [...prev, id]
    );
  };

  const runCheck = async (useSample: boolean) => {
    setError('');
    setLoading(true);
    try {
      const customFindings = customFinding.trim()
        ? [{ type: 'custom_security_finding', description: customFinding.trim() }]
        : [];
      const data = await api.runPolicyChecker({
        standards: selectedStandards,
        scan_id: scanId ? Number(scanId) : undefined,
        findings: customFindings,
        use_sample_findings: useSample,
        mode: settings?.preferred_mode,
      });
      setResult(data);
    } catch (err: any) {
      setError(err.message || 'Compliance assessment failed.');
    } finally {
      setLoading(false);
    }
  };

  return (
    <Layout>
      <div className="space-y-6">
        <div>
          <Link to="/dashboard" className="inline-flex items-center gap-1.5 text-xs font-bold text-[#5D688A] hover:text-[#222D50] mb-2">
            <ArrowLeft className="w-3.5 h-3.5" /> Back to Command Centre
          </Link>
          <div className="flex items-center gap-3">
            <div className="w-11 h-11 rounded-2xl bg-[#FFF0DC] flex items-center justify-center">
              <Scale className="w-5 h-5 text-[#222D50]" />
            </div>
            <div>
              <h1 className="text-2xl font-extrabold text-[#222D50]">Agent 4: Security Policy Checker</h1>
              <p className="text-sm text-[#5D688A]">
                Map security findings to ISO 27001, NIST CSF, and SOC 2 controls via RAG retrieval.
              </p>
            </div>
          </div>
        </div>

        <section className="cg-card p-6 space-y-4">
          <div>
            <label className="block text-xs font-bold uppercase tracking-wider text-[#5D688A] mb-2">
              Select Compliance Standards
            </label>
            <div className="flex flex-wrap gap-3">
              {ALL_STANDARDS.map((std) => {
                const active = selectedStandards.includes(std.id);
                return (
                  <button
                    key={std.id}
                    type="button"
                    onClick={() => toggleStandard(std.id)}
                    className={`px-4 py-2 rounded-xl text-xs font-bold border transition-colors ${
                      active
                        ? 'bg-[#FFF0DC] border-[#FCD34D] text-[#222D50]'
                        : 'bg-[#F0F2FA] border-transparent text-[#5D688A]'
                    }`}
                  >
                    {active ? '✓ ' : ''}
                    {std.label}
                  </button>
                );
              })}
            </div>
          </div>

          <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
            <div>
              <label className="block text-xs font-bold uppercase tracking-wider text-[#5D688A] mb-1.5">
                Import Findings from Scan (Optional)
              </label>
              <select
                value={scanId}
                onChange={(e) => setScanId(e.target.value)}
                className="w-full px-3.5 py-2.5 rounded-xl bg-[#F0F2FA] border border-[#222D50]/10 text-sm text-[#222D50]"
              >
                <option value="">Select a saved scan...</option>
                {recentScans.map((s) => (
                  <option key={s.id} value={s.id}>
                    #{s.id} – {s.title} ({s.overall_severity})
                  </option>
                ))}
              </select>
            </div>

            <div>
              <label className="block text-xs font-bold uppercase tracking-wider text-[#5D688A] mb-1.5">
                Or Enter Custom Security Finding
              </label>
              <input
                type="text"
                value={customFinding}
                onChange={(e) => setCustomFinding(e.target.value)}
                placeholder="e.g. Hardcoded API key in source code and container running as root"
                className="w-full px-3.5 py-2.5 rounded-xl bg-[#F0F2FA] border border-[#222D50]/10 text-sm text-[#222D50]"
              />
            </div>
          </div>

          <div className="flex flex-wrap gap-2.5">
            <button
              onClick={() => runCheck(false)}
              disabled={loading}
              className="inline-flex items-center gap-2 px-5 py-2.5 rounded-xl bg-[#222D50] text-white font-semibold text-sm hover:bg-[#2d3b68] disabled:opacity-60"
            >
              <Play className="w-4 h-4" />
              <span>{loading ? 'Assessing Controls...' : 'Assess Selected Findings'}</span>
            </button>
            <button
              onClick={() => runCheck(true)}
              disabled={loading}
              className="inline-flex items-center gap-2 px-5 py-2.5 rounded-xl bg-[#FFF0DC] text-[#222D50] font-bold text-sm hover:opacity-90 disabled:opacity-60"
            >
              <span>Assess Bundled Sample Findings</span>
            </button>
          </div>

          {error && (
            <div className="px-4 py-3 rounded-xl bg-[#FCE7ED] text-[#9D174D] text-sm font-medium">{error}</div>
          )}
        </section>

        {result && (
          <div className="space-y-5">
            <div className="cg-card p-4 bg-[#FFF0DC]/60 flex items-start gap-3">
              <AlertCircle className="w-5 h-5 text-[#9A3412] shrink-0 mt-0.5" />
              <div className="text-xs text-[#222D50]">
                <strong>Compliance Assessment Disclaimer (Scan #{result.scan_id}):</strong>{' '}
                {result.compliance_disclaimer}
              </div>
            </div>

            <div className="grid grid-cols-1 sm:grid-cols-3 gap-4">
              {result.standard_summary.map((s: any) => (
                <div key={s.standard} className="cg-card p-5">
                  <div className="text-xs font-bold uppercase text-[#5D688A]">{s.standard}</div>
                  <div className="text-2xl font-extrabold text-[#222D50] mt-1">
                    {s.implicated_controls_count} Control(s)
                  </div>
                  <div className="mt-2 flex flex-wrap gap-1.5">
                    {s.implicated_controls.map((c: string) => (
                      <span key={c} className="px-2 py-0.5 rounded-lg bg-[#FFF0DC] text-[#222D50] text-xs font-bold">
                        {c}
                      </span>
                    ))}
                  </div>
                </div>
              ))}
            </div>

            <section className="cg-card p-6 space-y-3">
              <h2 className="text-base font-bold text-[#222D50]">Mapped Control Gaps &amp; Recommendations</h2>
              {result.policy_gaps.map((g: any, idx: number) => (
                <div key={idx} className="p-4 rounded-2xl bg-[#F0F2FA]/75 border border-[#222D50]/5 space-y-2">
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <span className="font-bold text-sm text-[#222D50]">{g.finding_type}</span>
                    <div className="flex flex-wrap gap-1.5">
                      {g.matched_controls.map((ctrl: string) => (
                        <span key={ctrl} className="px-2.5 py-0.5 rounded-full bg-[#FFF0DC] text-[#9A3412] text-xs font-bold">
                          {ctrl}
                        </span>
                      ))}
                    </div>
                  </div>
                  <p className="text-xs text-[#5D688A]">{g.finding_description}</p>
                  {g.control_details?.map((cd: any, i: number) => (
                    <div key={i} className="p-3 rounded-xl bg-white text-xs text-[#222D50]">
                      <strong>[{cd.standard} {cd.control_id}]</strong> {cd.description}
                    </div>
                  ))}
                  <div className="text-xs font-semibold text-[#222D50] bg-[#E6EBFF]/60 px-3 py-2 rounded-xl">
                    Recommendation: {g.recommendation}
                  </div>
                </div>
              ))}
            </section>
          </div>
        )}
      </div>
    </Layout>
  );
}
