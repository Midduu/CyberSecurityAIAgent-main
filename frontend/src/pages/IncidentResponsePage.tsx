import React, { useEffect, useState } from 'react';
import { Link } from 'react-router-dom';
import { ArrowLeft, CheckCircle2, Download, GitBranch, Play, ShieldAlert, Siren, Upload } from 'lucide-react';
import { api } from '../api/client';
import { Layout } from '../components/Layout';
import { SeverityBadge } from '../components/SeverityBadge';
import { useAuth } from '../context/AuthContext';
import type { ExecutionTrace, ScanSummaryItem } from '../types';

export function IncidentResponsePage() {
  const { settings } = useAuth();
  const [logFiles, setLogFiles] = useState<File[]>([]);
  const [targetFiles, setTargetFiles] = useState<File[]>([]);
  const [useSampleLogs, setUseSampleLogs] = useState(true);
  const [useSampleTarget, setUseSampleTarget] = useState(true);
  const [includeMl, setIncludeMl] = useState(true);

  const [recentScans, setRecentScans] = useState<ScanSummaryItem[]>([]);
  const [selectedScanId, setSelectedScanId] = useState('');

  const [loading, setLoading] = useState(false);
  const [downloadingPdf, setDownloadingPdf] = useState(false);
  const [error, setError] = useState('');
  const [result, setResult] = useState<any>(null);

  useEffect(() => {
    api.scans(15).then((res) => setRecentScans(res.scans)).catch(() => {});
  }, []);

  const runFullOrchestration = async () => {
    setError('');
    setLoading(true);
    try {
      const fd = new FormData();
      fd.append('use_sample_logs', String(useSampleLogs || logFiles.length === 0));
      fd.append('use_sample_target', String(useSampleTarget || targetFiles.length === 0));
      fd.append('include_ml', String(includeMl));
      if (settings?.preferred_mode) fd.append('mode', settings.preferred_mode);
      if (!useSampleLogs) logFiles.forEach((f) => fd.append('log_files', f));
      if (!useSampleTarget) targetFiles.forEach((f) => fd.append('target_files', f));

      const data = await api.runOrchestration(fd);
      setResult(data);
    } catch (err: any) {
      setError(err.message || 'Multi-agent orchestration failed.');
    } finally {
      setLoading(false);
    }
  };

  const runFromPreviousScan = async () => {
    setError('');
    setLoading(true);
    try {
      const data = await api.runIncidentResponse({
        scan_id: selectedScanId ? Number(selectedScanId) : undefined,
        use_sample_data: !selectedScanId,
        mode: settings?.preferred_mode,
      });
      setResult({
        ...data,
        execution_traces: data.traces || [],
      });
    } catch (err: any) {
      setError(err.message || 'Incident response synthesis failed.');
    } finally {
      setLoading(false);
    }
  };

  const handleDownloadPdf = async () => {
    if (!result?.scan_id) return;
    setDownloadingPdf(true);
    try {
      const rep = await api.generateReport(result.scan_id);
      await api.downloadReportBlob(rep.report.id, `cyberguard_scan_${result.scan_id}.pdf`);
    } catch (err: any) {
      setError(err.message || 'Could not generate PDF report.');
    } finally {
      setDownloadingPdf(false);
    }
  };

  const traces: ExecutionTrace[] = result?.execution_traces || result?.traces || [];
  const plan = result?.incident_plan;
  const sev = result?.severity_analysis;

  return (
    <Layout>
      <div className="space-y-6">
        <div>
          <Link to="/dashboard" className="inline-flex items-center gap-1.5 text-xs font-bold text-[#5D688A] hover:text-[#222D50] mb-2">
            <ArrowLeft className="w-3.5 h-3.5" /> Back to Command Centre
          </Link>
          <div className="flex items-center gap-3">
            <div className="w-11 h-11 rounded-2xl bg-[#FCE7ED] flex items-center justify-center">
              <Siren className="w-5 h-5 text-[#222D50]" />
            </div>
            <div>
              <h1 className="text-2xl font-extrabold text-[#222D50]">
                Agent 5: Incident Response &amp; Multi-Agent Orchestration
              </h1>
              <p className="text-sm text-[#5D688A]">
                Initiate an integrated 5-agent LangGraph investigation or synthesize response actions from prior findings.
              </p>
            </div>
          </div>
        </div>

        {/* Integrated Orchestration & Standalone Synthesis Controls */}
        <div className="grid grid-cols-1 lg:grid-cols-3 gap-5">
          <section className="lg:col-span-2 cg-card p-6 space-y-4">
            <div className="flex items-center justify-between">
              <div className="flex items-center gap-2">
                <GitBranch className="w-4 h-4 text-[#222D50]" />
                <h2 className="text-base font-bold text-[#222D50]">Integrated 5-Agent LangGraph Investigation</h2>
              </div>
              <span className="text-xs px-2.5 py-1 rounded-full bg-[#E6EBFF] text-[#222D50] font-semibold">
                Parallel Fan-Out → Fan-In
              </span>
            </div>

            <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
              <div className="p-4 rounded-2xl bg-[#F0F2FA]/80 space-y-2">
                <label className="flex items-center gap-2 text-xs font-bold text-[#222D50]">
                  <input
                    type="checkbox"
                    checked={useSampleLogs}
                    onChange={(e) => setUseSampleLogs(e.target.checked)}
                    className="accent-[#222D50]"
                  />
                  <span>Use bundled sample logs</span>
                </label>
                {!useSampleLogs && (
                  <label className="flex items-center gap-2 px-3 py-2 rounded-xl bg-white border border-[#222D50]/10 text-xs font-semibold cursor-pointer">
                    <Upload className="w-3.5 h-3.5" />
                    <span>{logFiles.length ? `${logFiles.length} log file(s)` : 'Select .log/.txt files'}</span>
                    <input
                      type="file"
                      multiple
                      accept=".log,.txt"
                      className="hidden"
                      onChange={(e) => setLogFiles(Array.from(e.target.files || []))}
                    />
                  </label>
                )}
              </div>

              <div className="p-4 rounded-2xl bg-[#F0F2FA]/80 space-y-2">
                <label className="flex items-center gap-2 text-xs font-bold text-[#222D50]">
                  <input
                    type="checkbox"
                    checked={useSampleTarget}
                    onChange={(e) => setUseSampleTarget(e.target.checked)}
                    className="accent-[#222D50]"
                  />
                  <span>Use bundled sample target app</span>
                </label>
                {!useSampleTarget && (
                  <label className="flex items-center gap-2 px-3 py-2 rounded-xl bg-white border border-[#222D50]/10 text-xs font-semibold cursor-pointer">
                    <Upload className="w-3.5 h-3.5" />
                    <span>{targetFiles.length ? `${targetFiles.length} target file(s)` : 'Select code/Dockerfile'}</span>
                    <input
                      type="file"
                      multiple
                      className="hidden"
                      onChange={(e) => setTargetFiles(Array.from(e.target.files || []))}
                    />
                  </label>
                )}
              </div>
            </div>

            <div className="flex flex-wrap items-center justify-between gap-3">
              <label className="flex items-center gap-2 text-xs font-semibold text-[#5D688A]">
                <input
                  type="checkbox"
                  checked={includeMl}
                  onChange={(e) => setIncludeMl(e.target.checked)}
                  className="accent-[#222D50]"
                />
                <span>Include ML anomaly scoring in log branch</span>
              </label>
              <button
                onClick={runFullOrchestration}
                disabled={loading}
                className="inline-flex items-center gap-2 px-5 py-2.5 rounded-xl bg-[#222D50] text-white font-semibold text-sm hover:bg-[#2d3b68] disabled:opacity-60"
              >
                <Play className="w-4 h-4" />
                <span>{loading ? 'Running 5 Agents...' : 'Run Full Multi-Agent Pipeline'}</span>
              </button>
            </div>
          </section>

          <section className="cg-card p-6 space-y-4">
            <h2 className="text-base font-bold text-[#222D50]">Synthesize from Prior Scan</h2>
            <p className="text-xs text-[#5D688A]">
              Correlate findings from a saved Log Monitor or Vulnerability scan without re-running upstream agents.
            </p>
            <select
              value={selectedScanId}
              onChange={(e) => setSelectedScanId(e.target.value)}
              className="w-full px-3.5 py-2.5 rounded-xl bg-[#F0F2FA] border border-[#222D50]/10 text-sm text-[#222D50]"
            >
              <option value="">Sample Incident Baseline</option>
              {recentScans.map((s) => (
                <option key={s.id} value={s.id}>
                  #{s.id} – {s.title} ({s.overall_severity})
                </option>
              ))}
            </select>
            <button
              onClick={runFromPreviousScan}
              disabled={loading}
              className="w-full py-2.5 rounded-xl bg-[#FCE7ED] text-[#9D174D] font-bold text-sm hover:opacity-90 disabled:opacity-60"
            >
              Generate Incident Plan
            </button>
          </section>
        </div>

        {error && (
          <div className="px-4 py-3 rounded-xl bg-[#FCE7ED] text-[#9D174D] text-sm font-medium">{error}</div>
        )}

        {result && plan && (
          <div className="space-y-6">
            {/* Safety Banner + PDF Download */}
            <div className="cg-card p-5 flex flex-wrap items-center justify-between gap-4 bg-[#FCE7ED]/55">
              <div className="flex items-start gap-3 max-w-2xl">
                <ShieldAlert className="w-5 h-5 text-[#9D174D] shrink-0 mt-0.5" />
                <div className="text-xs text-[#222D50]">
                  <strong>Advisory-Only Safety Guarantee (Scan #{result.scan_id}):</strong>{' '}
                  {result.safety_notice}
                </div>
              </div>
              <button
                onClick={handleDownloadPdf}
                disabled={downloadingPdf}
                className="inline-flex items-center gap-2 px-4 py-2.5 rounded-xl bg-[#222D50] text-white text-xs font-bold hover:bg-[#2d3b68]"
              >
                <Download className="w-4 h-4" />
                <span>{downloadingPdf ? 'Generating PDF...' : 'Download PDF Report'}</span>
              </button>
            </div>

            {/* Explainable Severity & Executive Summary */}
            <section className="cg-card p-6 space-y-4">
              <div className="flex flex-wrap items-center justify-between gap-3">
                <div className="flex items-center gap-3">
                  <SeverityBadge severity={result.overall_severity} />
                  <span className="text-lg font-extrabold text-[#222D50]">
                    {sev?.priority_label || result.overall_severity}
                  </span>
                </div>
                {sev && (
                  <span className="px-3.5 py-1.5 rounded-full bg-[#E6EBFF] text-[#222D50] text-xs font-extrabold">
                    Explainable Priority Score: {sev.priority_score} / 100
                  </span>
                )}
              </div>

              <p className="text-sm text-[#222D50] leading-relaxed bg-[#F0F2FA]/80 p-4 rounded-2xl">
                {plan.executive_summary}
              </p>

              {sev?.rules_triggered?.length > 0 && (
                <div className="space-y-1.5">
                  <div className="text-xs font-bold uppercase tracking-wider text-[#5D688A]">
                    Explainable Severity Rules Triggered
                  </div>
                  {sev.rules_triggered.map((rule: string, i: number) => (
                    <div key={i} className="text-xs text-[#5D688A] flex items-center gap-2">
                      <CheckCircle2 className="w-3.5 h-3.5 text-[#222D50]" />
                      <span>{rule}</span>
                    </div>
                  ))}
                </div>
              )}
            </section>

            {/* Containment, Remediation, Recovery, Policy */}
            <div className="grid grid-cols-1 md:grid-cols-2 gap-5">
              <section className="cg-card p-6">
                <h3 className="text-base font-bold text-[#9D174D] mb-3">Immediate Containment Actions</h3>
                <ol className="space-y-2 text-sm text-[#222D50] list-decimal list-inside">
                  {(plan.immediate_containment_actions || []).map((a: string, i: number) => (
                    <li key={i} className="p-2.5 rounded-xl bg-[#FCE7ED]/50">{a}</li>
                  ))}
                </ol>
              </section>

              <section className="cg-card p-6">
                <h3 className="text-base font-bold text-[#9A3412] mb-3">Remediation Steps</h3>
                <ol className="space-y-2 text-sm text-[#222D50] list-decimal list-inside">
                  {(plan.remediation_actions || []).map((a: string, i: number) => (
                    <li key={i} className="p-2.5 rounded-xl bg-[#FFF0DC]/60">{a}</li>
                  ))}
                </ol>
              </section>

              <section className="cg-card p-6">
                <h3 className="text-base font-bold text-[#115E59] mb-3">Recovery Procedures</h3>
                <ol className="space-y-2 text-sm text-[#222D50] list-decimal list-inside">
                  {(plan.recovery_procedures || []).map((a: string, i: number) => (
                    <li key={i} className="p-2.5 rounded-xl bg-[#DDF5F0]/60">{a}</li>
                  ))}
                </ol>
              </section>

              <section className="cg-card p-6">
                <h3 className="text-base font-bold text-[#222D50] mb-3">Longer-Term Policy Recommendations</h3>
                <ol className="space-y-2 text-sm text-[#222D50] list-decimal list-inside">
                  {(plan.policy_recommendations || []).map((a: string, i: number) => (
                    <li key={i} className="p-2.5 rounded-xl bg-[#E6EBFF]/60">{a}</li>
                  ))}
                </ol>
              </section>
            </div>

            {/* Structured Agent Execution Trace */}
            {traces.length > 0 && (
              <section className="cg-card p-6">
                <h3 className="text-base font-bold text-[#222D50] mb-4">Agent Execution Trace</h3>
                <div className="overflow-x-auto">
                  <table className="w-full text-left text-xs">
                    <thead>
                      <tr className="text-[#5D688A] border-b border-[#222D50]/10">
                        <th className="py-2 pr-3">Agent</th>
                        <th className="py-2 pr-3">Stage</th>
                        <th className="py-2 pr-3">Task Description</th>
                        <th className="py-2 pr-3">Status</th>
                        <th className="py-2 pr-3">Findings</th>
                        <th className="py-2 pr-3">Duration</th>
                        <th className="py-2">Completed (UTC)</th>
                      </tr>
                    </thead>
                    <tbody className="divide-y divide-[#222D50]/5">
                      {traces.map((t, i) => (
                        <tr key={i}>
                          <td className="py-2.5 pr-3 font-bold text-[#222D50]">{t.agent_name}</td>
                          <td className="py-2.5 pr-3 text-[#5D688A]">{t.parallel_group}</td>
                          <td className="py-2.5 pr-3 text-[#5D688A] max-w-xs">{t.task_description}</td>
                          <td className="py-2.5 pr-3">
                            <span
                              className={`px-2 py-0.5 rounded-full font-bold ${
                                t.status === 'completed'
                                  ? 'bg-[#DDF5F0] text-[#115E59]'
                                  : 'bg-[#FCE7ED] text-[#9D174D]'
                              }`}
                            >
                              {t.status}
                            </span>
                          </td>
                          <td className="py-2.5 pr-3 font-bold">{t.findings_count}</td>
                          <td className="py-2.5 pr-3 font-mono">{t.duration_ms} ms</td>
                          <td className="py-2.5 font-mono text-[#5D688A]">
                            {new Date(t.completed_at).toLocaleTimeString()}
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              </section>
            )}
          </div>
        )}
      </div>
    </Layout>
  );
}
