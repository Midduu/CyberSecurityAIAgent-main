import React, { useState } from 'react';
import { Link } from 'react-router-dom';
import { ArrowLeft, Cpu, FileSearch, Play, Upload } from 'lucide-react';
import { api } from '../api/client';
import { Layout } from '../components/Layout';
import { SeverityBadge } from '../components/SeverityBadge';

export function LogMonitoringPage() {
  const [files, setFiles] = useState<File[]>([]);
  const [includeMl, setIncludeMl] = useState(true);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState('');
  const [result, setResult] = useState<any>(null);

  const runAnalysis = async (useSample: boolean) => {
    setError('');
    if (!useSample && files.length === 0) {
      setError('Please select one or more .log / .txt files, or run with bundled sample logs.');
      return;
    }
    setLoading(true);
    try {
      const fd = new FormData();
      fd.append('use_sample', String(useSample));
      fd.append('include_ml', String(includeMl));
      if (!useSample) {
        files.forEach((f) => fd.append('files', f));
      }
      const data = await api.runLogMonitoring(fd);
      setResult(data);
    } catch (err: any) {
      setError(err.message || 'Log monitoring failed.');
    } finally {
      setLoading(false);
    }
  };

  return (
    <Layout>
      <div className="space-y-6">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div>
            <Link to="/dashboard" className="inline-flex items-center gap-1.5 text-xs font-bold text-[#5D688A] hover:text-[#222D50] mb-2">
              <ArrowLeft className="w-3.5 h-3.5" /> Back to Command Centre
            </Link>
            <div className="flex items-center gap-3">
              <div className="w-11 h-11 rounded-2xl bg-[#E6EBFF] flex items-center justify-center">
                <FileSearch className="w-5 h-5 text-[#222D50]" />
              </div>
              <div>
                <h1 className="text-2xl font-extrabold text-[#222D50]">Agent 1: Log Monitoring Workspace</h1>
                <p className="text-sm text-[#5D688A]">
                  Analyze authentication &amp; firewall logs using deterministic rules + scikit-learn ML anomaly detection.
                </p>
              </div>
            </div>
          </div>
          <span className="px-3 py-1.5 rounded-full bg-[#E5EEFF] text-[#222D50] text-xs font-semibold">
            Point-in-Time Batch Analysis
          </span>
        </div>

        {/* Upload & Execution Card */}
        <section className="cg-card p-6 space-y-4">
          <div className="grid grid-cols-1 md:grid-cols-2 gap-4 items-center">
            <label className="flex flex-col items-center justify-center p-5 rounded-2xl border-2 border-dashed border-[#222D50]/15 bg-[#F0F2FA]/60 cursor-pointer hover:bg-[#E6EBFF]/40 transition-colors">
              <Upload className="w-6 h-6 text-[#222D50] mb-2" />
              <span className="text-sm font-bold text-[#222D50]">Upload .log or .txt files</span>
              <span className="text-xs text-[#5D688A] mt-1">
                {files.length > 0 ? `${files.length} file(s) selected: ${files.map((f) => f.name).join(', ')}` : 'OpenSSH auth.log and firewall logs supported'}
              </span>
              <input
                type="file"
                multiple
                accept=".log,.txt"
                className="hidden"
                onChange={(e) => setFiles(Array.from(e.target.files || []))}
              />
            </label>

            <div className="space-y-3">
              <label className="flex items-center gap-2.5 text-sm font-medium text-[#222D50] cursor-pointer">
                <input
                  type="checkbox"
                  checked={includeMl}
                  onChange={(e) => setIncludeMl(e.target.checked)}
                  className="w-4 h-4 rounded accent-[#222D50]"
                />
                <span>Enable ML Anomaly Detection (RandomForest + IsolationForest)</span>
              </label>

              <div className="flex flex-wrap gap-2.5">
                <button
                  onClick={() => runAnalysis(false)}
                  disabled={loading}
                  className="inline-flex items-center gap-2 px-5 py-2.5 rounded-xl bg-[#222D50] text-white font-semibold text-sm hover:bg-[#2d3b68] disabled:opacity-60"
                >
                  <Play className="w-4 h-4" />
                  <span>{loading ? 'Analyzing...' : 'Analyze Uploaded Logs'}</span>
                </button>
                <button
                  onClick={() => runAnalysis(true)}
                  disabled={loading}
                  className="inline-flex items-center gap-2 px-5 py-2.5 rounded-xl bg-[#E6EBFF] text-[#222D50] font-bold text-sm hover:bg-[#d7dfff] disabled:opacity-60"
                >
                  <span>Run on Sample Logs</span>
                </button>
              </div>
            </div>
          </div>

          {error && (
            <div className="px-4 py-3 rounded-xl bg-[#FCE7ED] text-[#9D174D] text-sm font-medium">{error}</div>
          )}
        </section>

        {result && (
          <div className="space-y-6">
            {/* Summary Metrics */}
            <div className="grid grid-cols-2 sm:grid-cols-4 gap-4">
              <div className="cg-card p-4">
                <div className="text-xs font-semibold text-[#5D688A]">Files Scanned</div>
                <div className="text-2xl font-extrabold text-[#222D50] mt-1">{result.files_scanned}</div>
              </div>
              <div className="cg-card p-4">
                <div className="text-xs font-semibold text-[#5D688A]">Total Lines</div>
                <div className="text-2xl font-extrabold text-[#222D50] mt-1">{result.total_lines}</div>
              </div>
              <div className="cg-card p-4">
                <div className="text-xs font-semibold text-[#5D688A]">Rule Detections</div>
                <div className="text-2xl font-extrabold text-[#222D50] mt-1">{result.detected_events.length}</div>
              </div>
              <div className="cg-card p-4">
                <div className="text-xs font-semibold text-[#5D688A]">Suspicious IPs</div>
                <div className="text-2xl font-extrabold text-[#222D50] mt-1">{result.suspicious_ips.length}</div>
              </div>
            </div>

            {/* Suspicious IPs */}
            <section className="cg-card p-6">
              <div className="flex flex-wrap items-center justify-between gap-2 mb-3">
                <h2 className="text-base font-bold text-[#222D50]">Flagged Suspicious IP Addresses</h2>
                <span className="text-xs text-[#5D688A]">Saved as Scan #{result.scan_id}</span>
              </div>
              {result.suspicious_ips.length === 0 ? (
                <p className="text-sm text-[#5D688A]">No suspicious IP addresses flagged.</p>
              ) : (
                <div className="flex flex-wrap gap-2">
                  {result.suspicious_ips.map((ip: string) => (
                    <Link
                      key={ip}
                      to={`/agents/threat-intelligence?ip=${encodeURIComponent(ip)}`}
                      className="px-3.5 py-1.5 rounded-full bg-[#FCE7ED] text-[#9D174D] text-xs font-bold hover:opacity-80"
                    >
                      {ip} → Investigate in Threat Intel
                    </Link>
                  ))}
                </div>
              )}
            </section>

            {/* Rule-Based Detections */}
            <section className="cg-card p-6">
              <h2 className="text-base font-bold text-[#222D50] mb-4">Detected Security Events (Rule-Based Engine)</h2>
              {result.detected_events.length === 0 ? (
                <p className="text-sm text-[#5D688A]">No rule-based anomalies detected in the provided logs.</p>
              ) : (
                <div className="space-y-3">
                  {result.detected_events.map((ev: any, idx: number) => (
                    <div key={idx} className="p-4 rounded-2xl bg-[#F0F2FA]/75 border border-[#222D50]/5">
                      <div className="flex flex-wrap items-center justify-between gap-2">
                        <div className="flex items-center gap-2.5">
                          <SeverityBadge severity={ev.severity} />
                          <span className="font-bold text-sm text-[#222D50]">{ev.type}</span>
                          <span className="text-xs px-2 py-0.5 rounded-lg bg-white text-[#5D688A] font-semibold">
                            IP: {ev.source_ip}
                          </span>
                        </div>
                        <span className="text-xs text-[#5D688A] font-mono">{ev.timestamp}</span>
                      </div>
                      <p className="mt-2 text-sm text-[#222D50]">{ev.description}</p>
                      {ev.evidence?.length > 0 && (
                        <div className="mt-2 bg-white rounded-xl p-3 text-xs font-mono text-[#5D688A] space-y-1 overflow-x-auto">
                          {ev.evidence.slice(0, 5).map((line: string, i: number) => (
                            <div key={i}>{line}</div>
                          ))}
                        </div>
                      )}
                    </div>
                  ))}
                </div>
              )}
            </section>

            {/* ML Anomaly Detection & Evaluation */}
            {result.ml_analysis && (
              <section className="cg-card p-6 space-y-4">
                <div className="flex items-center gap-2.5">
                  <div className="w-9 h-9 rounded-xl bg-[#DDF5F0] flex items-center justify-center">
                    <Cpu className="w-4 h-4 text-[#222D50]" />
                  </div>
                  <div>
                    <h2 className="text-base font-bold text-[#222D50]">
                      ML Anomaly Detection &amp; Model Evaluation
                    </h2>
                    <p className="text-xs text-[#5D688A]">
                      {result.ml_analysis.model_evaluation.model_name}
                    </p>
                  </div>
                </div>

                <div className="grid grid-cols-2 sm:grid-cols-4 gap-3">
                  <div className="p-3.5 rounded-2xl bg-[#DDF5F0]/60">
                    <div className="text-xs font-semibold text-[#5D688A]">Accuracy</div>
                    <div className="text-xl font-extrabold text-[#222D50]">
                      {(result.ml_analysis.model_evaluation.accuracy * 100).toFixed(1)}%
                    </div>
                  </div>
                  <div className="p-3.5 rounded-2xl bg-[#E6EBFF]/70">
                    <div className="text-xs font-semibold text-[#5D688A]">Precision</div>
                    <div className="text-xl font-extrabold text-[#222D50]">
                      {(result.ml_analysis.model_evaluation.precision * 100).toFixed(1)}%
                    </div>
                  </div>
                  <div className="p-3.5 rounded-2xl bg-[#E5EEFF]/70">
                    <div className="text-xs font-semibold text-[#5D688A]">Recall</div>
                    <div className="text-xl font-extrabold text-[#222D50]">
                      {(result.ml_analysis.model_evaluation.recall * 100).toFixed(1)}%
                    </div>
                  </div>
                  <div className="p-3.5 rounded-2xl bg-[#FFF0DC]/70">
                    <div className="text-xs font-semibold text-[#5D688A]">F1 Score</div>
                    <div className="text-xl font-extrabold text-[#222D50]">
                      {(result.ml_analysis.model_evaluation.f1_score * 100).toFixed(1)}%
                    </div>
                  </div>
                </div>

                <p className="text-xs text-[#5D688A]">
                  {result.ml_analysis.model_evaluation.dataset_note} Confusion Matrix (Test n=
                  {result.ml_analysis.model_evaluation.test_samples}):{' '}
                  <code className="px-1.5 py-0.5 rounded bg-[#F0F2FA] text-[#222D50]">
                    {JSON.stringify(result.ml_analysis.model_evaluation.confusion_matrix)}
                  </code>
                </p>

                {result.ml_analysis.anomalies.length > 0 && (
                  <div className="overflow-x-auto">
                    <table className="w-full text-left text-xs">
                      <thead>
                        <tr className="text-[#5D688A] border-b border-[#222D50]/10">
                          <th className="py-2 pr-3">Line</th>
                          <th className="py-2 pr-3">Severity</th>
                          <th className="py-2 pr-3">Source IP</th>
                          <th className="py-2 pr-3">RF Prob</th>
                          <th className="py-2 pr-3">Isolation Outlier</th>
                          <th className="py-2">Log Excerpt</th>
                        </tr>
                      </thead>
                      <tbody className="divide-y divide-[#222D50]/5">
                        {result.ml_analysis.anomalies.slice(0, 12).map((a: any, i: number) => (
                          <tr key={i}>
                            <td className="py-2 pr-3 font-mono">{a.line_number}</td>
                            <td className="py-2 pr-3"><SeverityBadge severity={a.severity} /></td>
                            <td className="py-2 pr-3 font-semibold">{a.source_ip}</td>
                            <td className="py-2 pr-3">{(a.rf_anomaly_probability * 100).toFixed(1)}%</td>
                            <td className="py-2 pr-3">{a.isolation_forest_outlier ? 'Yes' : 'No'}</td>
                            <td className="py-2 font-mono text-[#5D688A] max-w-md truncate">{a.raw_line}</td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  </div>
                )}
              </section>
            )}
          </div>
        )}
      </div>
    </Layout>
  );
}
