import { useEffect, useState } from 'react';
import { Link } from 'react-router-dom';
import { ArrowLeft, Download, FileText, Plus } from 'lucide-react';
import { api } from '../api/client';
import { Layout } from '../components/Layout';
import { SeverityBadge } from '../components/SeverityBadge';
import type { ReportItem, ScanSummaryItem } from '../types';

export function ReportsPage() {
  const [reports, setReports] = useState<ReportItem[]>([]);
  const [scans, setScans] = useState<ScanSummaryItem[]>([]);
  const [selectedScanId, setSelectedScanId] = useState('');
  const [generating, setGenerating] = useState(false);
  const [error, setError] = useState('');

  const loadData = async () => {
    try {
      const [repRes, scanRes] = await Promise.all([api.reports(), api.scans(30)]);
      setReports(repRes.reports);
      setScans(scanRes.scans);
      if (scanRes.scans.length > 0 && !selectedScanId) {
        setSelectedScanId(String(scanRes.scans[0].id));
      }
    } catch (err: any) {
      setError(err.message || 'Failed to load reports.');
    }
  };

  useEffect(() => {
    loadData();
  }, []);

  const handleGenerate = async () => {
    if (!selectedScanId) return;
    setError('');
    setGenerating(true);
    try {
      await api.generateReport(Number(selectedScanId));
      await loadData();
    } catch (err: any) {
      setError(err.message || 'Failed to generate PDF report.');
    } finally {
      setGenerating(false);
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
            <div className="w-11 h-11 rounded-2xl bg-[#E5EEFF] flex items-center justify-center">
              <FileText className="w-5 h-5 text-[#222D50]" />
            </div>
            <div>
              <h1 className="text-2xl font-extrabold text-[#222D50]">Security Reports Center</h1>
              <p className="text-sm text-[#5D688A]">
                Generate and download structured PDF incident &amp; vulnerability reports from saved scans.
              </p>
            </div>
          </div>
        </div>

        <section className="cg-card p-6 space-y-4">
          <h2 className="text-base font-bold text-[#222D50]">Generate New PDF Report</h2>
          <div className="flex flex-wrap gap-3 items-center">
            <select
              value={selectedScanId}
              onChange={(e) => setSelectedScanId(e.target.value)}
              className="flex-1 min-w-[240px] px-3.5 py-2.5 rounded-xl bg-[#F0F2FA] border border-[#222D50]/10 text-sm text-[#222D50]"
            >
              {scans.length === 0 ? (
                <option value="">No saved scans available yet</option>
              ) : (
                scans.map((s) => (
                  <option key={s.id} value={s.id}>
                    Scan #{s.id} – {s.title} ({s.overall_severity})
                  </option>
                ))
              )}
            </select>
            <button
              onClick={handleGenerate}
              disabled={generating || !selectedScanId}
              className="inline-flex items-center gap-2 px-5 py-2.5 rounded-xl bg-[#222D50] text-white text-sm font-semibold hover:bg-[#2d3b68] disabled:opacity-50"
            >
              <Plus className="w-4 h-4" />
              <span>{generating ? 'Generating PDF...' : 'Generate PDF Report'}</span>
            </button>
          </div>
          {error && (
            <div className="px-4 py-3 rounded-xl bg-[#FCE7ED] text-[#9D174D] text-sm font-medium">{error}</div>
          )}
        </section>

        <section className="cg-card p-6">
          <h2 className="text-base font-bold text-[#222D50] mb-4">Generated PDF Reports ({reports.length})</h2>
          {reports.length === 0 ? (
            <p className="text-sm text-[#5D688A]">
              No PDF reports generated yet. Run any scan or select one above to generate a downloadable PDF.
            </p>
          ) : (
            <div className="space-y-3">
              {reports.map((rep) => (
                <div
                  key={rep.id}
                  className="flex flex-wrap items-center justify-between gap-3 p-4 rounded-2xl bg-[#F0F2FA]/75 border border-[#222D50]/5"
                >
                  <div>
                    <div className="flex items-center gap-2.5">
                      <span className="font-bold text-sm text-[#222D50]">{rep.title}</span>
                      <SeverityBadge severity={rep.overall_severity} />
                    </div>
                    <div className="text-xs text-[#5D688A] mt-1">
                      Report #{rep.id} · Scan #{rep.scan_id} · Created {new Date(rep.created_at).toLocaleString()}
                    </div>
                  </div>
                  <button
                    onClick={() => api.downloadReportBlob(rep.id, `cyberguard_report_${rep.id}.pdf`)}
                    className="inline-flex items-center gap-2 px-4 py-2 rounded-xl bg-[#E6EBFF] text-[#222D50] text-xs font-bold hover:bg-[#d6deff]"
                  >
                    <Download className="w-4 h-4" />
                    <span>Download PDF</span>
                  </button>
                </div>
              ))}
            </div>
          )}
        </section>
      </div>
    </Layout>
  );
}
