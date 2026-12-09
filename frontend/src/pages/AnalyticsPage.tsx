import { useEffect, useState } from 'react';
import { Link } from 'react-router-dom';
import { ArrowLeft, BarChart3, Download, Eye, TrendingUp } from 'lucide-react';
import { api } from '../api/client';
import { Layout } from '../components/Layout';
import { SeverityBadge } from '../components/SeverityBadge';
import type { AnalyticsData } from '../types';

export function AnalyticsPage() {
  const [data, setData] = useState<AnalyticsData | null>(null);
  const [selectedScan, setSelectedScan] = useState<any>(null);
  const [loading, setLoading] = useState(true);

  useEffect(() => {
    api
      .analytics()
      .then(setData)
      .catch(() => setData(null))
      .finally(() => setLoading(false));
  }, []);

  const inspectScan = async (scanId: number) => {
    try {
      const res = await api.scanDetail(scanId);
      setSelectedScan(res.scan);
    } catch {
      setSelectedScan(null);
    }
  };

  const generateAndDownload = async (scanId: number) => {
    const rep = await api.generateReport(scanId);
    await api.downloadReportBlob(rep.report.id, `cyberguard_scan_${scanId}.pdf`);
  };

  const maxSev = Math.max(1, ...(data?.events_by_severity.map((e) => e.count) || [1]));
  const maxCat = Math.max(1, ...(data?.vulnerabilities_by_category.map((v) => v.count) || [1]));

  return (
    <Layout>
      <div className="space-y-6">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div>
            <Link to="/dashboard" className="inline-flex items-center gap-1.5 text-xs font-bold text-[#5D688A] hover:text-[#222D50] mb-2">
              <ArrowLeft className="w-3.5 h-3.5" /> Back to Command Centre
            </Link>
            <div className="flex items-center gap-3">
              <div className="w-11 h-11 rounded-2xl bg-[#E5EEFF] flex items-center justify-center">
                <TrendingUp className="w-5 h-5 text-[#222D50]" />
              </div>
              <div>
                <h1 className="text-2xl font-extrabold text-[#222D50]">Security Analytics &amp; Investigation History</h1>
                <p className="text-sm text-[#5D688A]">
                  Severity distributions, vulnerability categories, agent performance, and historical scan audits.
                </p>
              </div>
            </div>
          </div>

          <Link
            to="/reports"
            className="inline-flex items-center gap-2 px-4 py-2.5 rounded-xl bg-[#222D50] text-white text-xs font-bold hover:bg-[#2d3b68]"
          >
            <BarChart3 className="w-4 h-4" />
            <span>Open PDF Reports Center</span>
          </Link>
        </div>

        {loading ? (
          <div className="cg-card p-8 text-center text-sm text-[#5D688A]">Loading analytics...</div>
        ) : !data ? (
          <div className="cg-card p-8 text-center text-sm text-[#5D688A]">Could not load analytics data.</div>
        ) : (
          <div className="space-y-6">
            <div className="grid grid-cols-1 md:grid-cols-2 gap-5">
              {/* Findings by Severity */}
              <section className="cg-card p-6">
                <h2 className="text-base font-bold text-[#222D50] mb-4">Security Findings by Severity</h2>
                {data.events_by_severity.length === 0 ? (
                  <p className="text-sm text-[#5D688A]">No findings recorded yet.</p>
                ) : (
                  <div className="space-y-3">
                    {data.events_by_severity.map((item) => (
                      <div key={item.severity} className="space-y-1">
                        <div className="flex justify-between text-xs font-bold">
                          <span>{item.severity}</span>
                          <span>{item.count}</span>
                        </div>
                        <div className="h-3 rounded-full bg-[#F0F2FA] overflow-hidden">
                          <div
                            className="h-full rounded-full bg-[#222D50]"
                            style={{ width: `${Math.round((item.count / maxSev) * 100)}%` }}
                          />
                        </div>
                      </div>
                    ))}
                  </div>
                )}
              </section>

              {/* Vulnerabilities by Category */}
              <section className="cg-card p-6">
                <h2 className="text-base font-bold text-[#222D50] mb-4">Vulnerabilities by Category</h2>
                {data.vulnerabilities_by_category.length === 0 ? (
                  <p className="text-sm text-[#5D688A]">No vulnerability scan findings recorded yet.</p>
                ) : (
                  <div className="space-y-3">
                    {data.vulnerabilities_by_category.map((item) => (
                      <div key={item.category} className="space-y-1">
                        <div className="flex justify-between text-xs font-bold">
                          <span>{item.category}</span>
                          <span>{item.count}</span>
                        </div>
                        <div className="h-3 rounded-full bg-[#F0F2FA] overflow-hidden">
                          <div
                            className="h-full rounded-full bg-[#6B7699]"
                            style={{ width: `${Math.round((item.count / maxCat) * 100)}%` }}
                          />
                        </div>
                      </div>
                    ))}
                  </div>
                )}
              </section>
            </div>

            {/* Agent Execution Statistics & Trends */}
            <div className="grid grid-cols-1 lg:grid-cols-2 gap-5">
              <section className="cg-card p-6">
                <h2 className="text-base font-bold text-[#222D50] mb-4">Agent Execution Statistics</h2>
                {data.agent_execution_statistics.length === 0 ? (
                  <p className="text-sm text-[#5D688A]">No agent executions recorded yet.</p>
                ) : (
                  <div className="overflow-x-auto">
                    <table className="w-full text-left text-xs">
                      <thead>
                        <tr className="text-[#5D688A] border-b border-[#222D50]/10">
                          <th className="py-2 pr-3">Agent</th>
                          <th className="py-2 pr-3">Runs</th>
                          <th className="py-2 pr-3">Succeeded</th>
                          <th className="py-2 pr-3">Findings</th>
                          <th className="py-2">Avg ms</th>
                        </tr>
                      </thead>
                      <tbody className="divide-y divide-[#222D50]/5">
                        {data.agent_execution_statistics.map((st) => (
                          <tr key={st.agent_name}>
                            <td className="py-2.5 pr-3 font-bold text-[#222D50]">{st.agent_name}</td>
                            <td className="py-2.5 pr-3">{st.runs}</td>
                            <td className="py-2.5 pr-3 text-[#115E59] font-bold">{st.succeeded}</td>
                            <td className="py-2.5 pr-3">{st.findings_generated}</td>
                            <td className="py-2.5 font-mono">{st.avg_duration_ms}</td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  </div>
                )}
              </section>

              <section className="cg-card p-6">
                <h2 className="text-base font-bold text-[#222D50] mb-4">Incident Trends (Daily)</h2>
                {data.incident_trends.length === 0 ? (
                  <p className="text-sm text-[#5D688A]">Run investigations to observe daily incident trends.</p>
                ) : (
                  <div className="overflow-x-auto">
                    <table className="w-full text-left text-xs">
                      <thead>
                        <tr className="text-[#5D688A] border-b border-[#222D50]/10">
                          <th className="py-2 pr-3">Date</th>
                          <th className="py-2 pr-3">Scans</th>
                          <th className="py-2 pr-3">Log Events</th>
                          <th className="py-2 pr-3">Vulns</th>
                          <th className="py-2">Critical</th>
                        </tr>
                      </thead>
                      <tbody className="divide-y divide-[#222D50]/5">
                        {data.incident_trends.map((t) => (
                          <tr key={t.date}>
                            <td className="py-2.5 pr-3 font-mono font-semibold">{t.date}</td>
                            <td className="py-2.5 pr-3">{t.scans}</td>
                            <td className="py-2.5 pr-3">{t.events}</td>
                            <td className="py-2.5 pr-3">{t.vulnerabilities}</td>
                            <td className="py-2.5 font-bold text-[#9D174D]">{t.critical_count}</td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  </div>
                )}
              </section>
            </div>

            {/* Investigation History */}
            <section className="cg-card p-6">
              <h2 className="text-base font-bold text-[#222D50] mb-4">Investigation History</h2>
              {data.investigation_history.length === 0 ? (
                <p className="text-sm text-[#5D688A]">No investigations saved yet.</p>
              ) : (
                <div className="space-y-3">
                  {data.investigation_history.map((scan) => (
                    <div
                      key={scan.id}
                      className="flex flex-wrap items-center justify-between gap-3 p-4 rounded-2xl bg-[#F0F2FA]/75 border border-[#222D50]/5"
                    >
                      <div className="min-w-0 flex-1">
                        <div className="flex flex-wrap items-center gap-2">
                          <span className="text-xs font-mono font-bold text-[#5D688A]">#{scan.id}</span>
                          <span className="font-bold text-sm text-[#222D50]">{scan.title}</span>
                          <SeverityBadge severity={scan.overall_severity} />
                          <span className="text-[11px] px-2 py-0.5 rounded-full bg-white text-[#5D688A] font-semibold">
                            {scan.mode.toUpperCase()}
                          </span>
                        </div>
                        <p className="text-xs text-[#5D688A] mt-1 line-clamp-2">{scan.summary}</p>
                      </div>
                      <div className="flex items-center gap-2">
                        <button
                          onClick={() => inspectScan(scan.id)}
                          className="inline-flex items-center gap-1 px-3 py-1.5 rounded-xl bg-white border border-[#222D50]/10 text-xs font-bold text-[#222D50] hover:bg-[#E6EBFF]"
                        >
                          <Eye className="w-3.5 h-3.5" /> Inspect
                        </button>
                        <button
                          onClick={() => generateAndDownload(scan.id)}
                          className="inline-flex items-center gap-1 px-3 py-1.5 rounded-xl bg-[#E6EBFF] text-xs font-bold text-[#222D50] hover:bg-[#d6deff]"
                        >
                          <Download className="w-3.5 h-3.5" /> PDF
                        </button>
                      </div>
                    </div>
                  ))}
                </div>
              )}
            </section>

            {/* Scan Detail Modal/Panel */}
            {selectedScan && (
              <section className="cg-card p-6 border-2 border-[#222D50]/15 space-y-3">
                <div className="flex items-center justify-between">
                  <h3 className="text-base font-extrabold text-[#222D50]">
                    Scan #{selectedScan.id} Detail – {selectedScan.title}
                  </h3>
                  <button
                    onClick={() => setSelectedScan(null)}
                    className="text-xs font-bold text-[#5D688A] hover:text-[#222D50]"
                  >
                    Close ✕
                  </button>
                </div>
                <p className="text-xs text-[#5D688A]">
                  Inputs: {selectedScan.input_summary} · Mode: {selectedScan.mode} · Priority Score:{' '}
                  {selectedScan.priority_score}/100
                </p>
                <div className="space-y-2 max-h-72 overflow-y-auto">
                  {selectedScan.findings.map((f: any) => (
                    <div key={f.id} className="p-3 rounded-xl bg-[#F0F2FA] text-xs">
                      <div className="flex items-center gap-2 mb-1">
                        <SeverityBadge severity={f.severity} />
                        <span className="font-bold text-[#222D50]">{f.finding_type}</span>
                        <span className="text-[#5D688A]">({f.source_or_component})</span>
                      </div>
                      <div className="text-[#222D50]">{f.description}</div>
                    </div>
                  ))}
                </div>
              </section>
            )}
          </div>
        )}
      </div>
    </Layout>
  );
}
