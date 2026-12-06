import React, { useEffect, useState } from 'react';
import { Link, useSearchParams } from 'react-router-dom';
import { ArrowLeft, BrainCircuit, Info, Search } from 'lucide-react';
import { api } from '../api/client';
import { Layout } from '../components/Layout';
import { SeverityBadge } from '../components/SeverityBadge';
import { useAuth } from '../context/AuthContext';
import type { ScanSummaryItem } from '../types';

export function ThreatIntelPage() {
  const [searchParams] = useSearchParams();
  const { settings } = useAuth();

  const [cveId, setCveId] = useState('');
  const [suspiciousIp, setSuspiciousIp] = useState(searchParams.get('ip') || '');
  const [queryText, setQueryText] = useState('');
  const [selectedScanId, setSelectedScanId] = useState<string>('');
  const [recentScans, setRecentScans] = useState<ScanSummaryItem[]>([]);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState('');
  const [result, setResult] = useState<any>(null);

  useEffect(() => {
    api.scans(15).then((res) => setRecentScans(res.scans)).catch(() => {});
  }, []);

  const handleInvestigate = async (e: React.FormEvent) => {
    e.preventDefault();
    setError('');
    setLoading(true);
    try {
      const data = await api.runThreatIntel({
        cve_id: cveId.trim() || undefined,
        suspicious_ip: suspiciousIp.trim() || undefined,
        query_text: queryText.trim() || undefined,
        scan_id: selectedScanId ? Number(selectedScanId) : undefined,
        mode: settings?.preferred_mode,
      });
      setResult(data);
    } catch (err: any) {
      setError(err.message || 'Threat investigation failed.');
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
            <div className="w-11 h-11 rounded-2xl bg-[#DDF5F0] flex items-center justify-center">
              <BrainCircuit className="w-5 h-5 text-[#222D50]" />
            </div>
            <div>
              <h1 className="text-2xl font-extrabold text-[#222D50]">Agent 3: Threat Intelligence Workspace</h1>
              <p className="text-sm text-[#5D688A]">
                RAG-powered CVE &amp; advisory investigation over the curated cybersecurity knowledge base.
              </p>
            </div>
          </div>
        </div>

        <form onSubmit={handleInvestigate} className="cg-card p-6 space-y-4">
          <div className="grid grid-cols-1 md:grid-cols-3 gap-4">
            <div>
              <label className="block text-xs font-bold uppercase tracking-wider text-[#5D688A] mb-1.5">
                CVE Identifier
              </label>
              <input
                type="text"
                value={cveId}
                onChange={(e) => setCveId(e.target.value)}
                placeholder="e.g. CVE-2023-38408"
                className="w-full px-3.5 py-2.5 rounded-xl bg-[#F0F2FA] border border-[#222D50]/10 text-sm text-[#222D50]"
              />
            </div>

            <div>
              <label className="block text-xs font-bold uppercase tracking-wider text-[#5D688A] mb-1.5">
                Suspicious IP Address
              </label>
              <input
                type="text"
                value={suspiciousIp}
                onChange={(e) => setSuspiciousIp(e.target.value)}
                placeholder="e.g. 185.220.101.7"
                className="w-full px-3.5 py-2.5 rounded-xl bg-[#F0F2FA] border border-[#222D50]/10 text-sm text-[#222D50]"
              />
            </div>

            <div>
              <label className="block text-xs font-bold uppercase tracking-wider text-[#5D688A] mb-1.5">
                Link Findings from Scan (Optional)
              </label>
              <select
                value={selectedScanId}
                onChange={(e) => setSelectedScanId(e.target.value)}
                className="w-full px-3.5 py-2.5 rounded-xl bg-[#F0F2FA] border border-[#222D50]/10 text-sm text-[#222D50]"
              >
                <option value="">None (manual query only)</option>
                {recentScans.map((s) => (
                  <option key={s.id} value={s.id}>
                    #{s.id} – {s.title} ({s.overall_severity})
                  </option>
                ))}
              </select>
            </div>
          </div>

          <div>
            <label className="block text-xs font-bold uppercase tracking-wider text-[#5D688A] mb-1.5">
              Threat / Vulnerability Description
            </label>
            <input
              type="text"
              value={queryText}
              onChange={(e) => setQueryText(e.target.value)}
              placeholder="e.g. PyYAML deserialization remote code execution or SSH brute force attack"
              className="w-full px-3.5 py-2.5 rounded-xl bg-[#F0F2FA] border border-[#222D50]/10 text-sm text-[#222D50]"
            />
          </div>

          <div className="flex flex-wrap items-center justify-between gap-3">
            <div className="flex flex-wrap gap-2 text-xs">
              <button
                type="button"
                onClick={() => {
                  setCveId('CVE-2019-20477');
                  setQueryText('PyYAML yaml.load remote code execution');
                }}
                className="px-3 py-1 rounded-full bg-[#E6EBFF] text-[#222D50] font-semibold"
              >
                Try: CVE-2019-20477
              </button>
              <button
                type="button"
                onClick={() => {
                  setCveId('');
                  setSuspiciousIp('185.220.101.7');
                  setQueryText('SSH brute force failed login followed by privilege escalation');
                }}
                className="px-3 py-1 rounded-full bg-[#DDF5F0] text-[#222D50] font-semibold"
              >
                Try: SSH Brute Force Pattern
              </button>
            </div>

            <button
              type="submit"
              disabled={loading}
              className="inline-flex items-center gap-2 px-5 py-2.5 rounded-xl bg-[#222D50] text-white font-semibold text-sm hover:bg-[#2d3b68] disabled:opacity-60"
            >
              <Search className="w-4 h-4" />
              <span>{loading ? 'Searching RAG KB...' : 'Investigate Threat'}</span>
            </button>
          </div>

          {error && (
            <div className="px-4 py-3 rounded-xl bg-[#FCE7ED] text-[#9D174D] text-sm font-medium">{error}</div>
          )}
        </form>

        {result && (
          <div className="space-y-4">
            <div className="cg-card p-4 flex items-start gap-3 bg-[#E5EEFF]/60">
              <Info className="w-5 h-5 text-[#222D50] shrink-0 mt-0.5" />
              <div className="text-xs text-[#222D50] space-y-1">
                <div>
                  <strong>Backend:</strong> {result.retrieval_backend} ({result.kb_entries_count} local KB records) ·{' '}
                  <strong>Saved Scan:</strong> #{result.scan_id}
                </div>
                <div className="text-[#5D688A]">{result.threat_feed_disclaimer}</div>
              </div>
            </div>

            {result.investigations.map((inv: any, idx: number) => (
              <section key={idx} className="cg-card p-6 space-y-4">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <h2 className="text-base font-bold text-[#222D50]">{inv.query}</h2>
                  <span className="px-2.5 py-1 rounded-full bg-[#DDF5F0] text-[#115E59] text-xs font-bold">
                    {inv.matched_cves.length} Match(es)
                  </span>
                </div>

                <p className="text-sm text-[#5D688A] whitespace-pre-line bg-[#F0F2FA]/70 p-4 rounded-2xl">
                  {inv.analysis}
                </p>

                {inv.evidence_records.length > 0 && (
                  <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
                    {inv.evidence_records.map((rec: any) => (
                      <div key={rec.id} className="p-4 rounded-2xl border border-[#222D50]/10 bg-white space-y-1.5">
                        <div className="flex items-center justify-between gap-2">
                          <span className="font-extrabold text-sm text-[#222D50]">{rec.id}</span>
                          <div className="flex items-center gap-2">
                            <span className="text-xs font-bold text-[#5D688A]">CVSS {rec.cvss}</span>
                            <SeverityBadge severity={rec.severity} />
                          </div>
                        </div>
                        <p className="text-xs text-[#5D688A] leading-relaxed">{rec.summary}</p>
                        <div className="text-[11px] text-[#5D688A] pt-1">
                          Software: {(rec.affected_software || []).join(', ') || 'n/a'} · Published: {rec.published}
                          {rec.relevance !== null ? ` · Relevance: ${rec.relevance}` : ''}
                        </div>
                      </div>
                    ))}
                  </div>
                )}
              </section>
            ))}
          </div>
        )}
      </div>
    </Layout>
  );
}
