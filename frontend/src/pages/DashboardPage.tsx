import { useEffect, useState } from 'react';
import { Link } from 'react-router-dom';
import {
  Activity,
  AlertTriangle,
  ArrowRight,
  BrainCircuit,
  Clock,
  FileSearch,
  Scale,
  ScanSearch,
  ShieldAlert,
  Siren,
  TrendingUp,
} from 'lucide-react';
import { api } from '../api/client';
import { Layout } from '../components/Layout';
import { SeverityBadge } from '../components/SeverityBadge';
import { useAuth } from '../context/AuthContext';
import type { DashboardSummary } from '../types';

const WORKSPACES = [
  {
    title: 'Log Monitoring',
    subtitle: 'Identify suspicious activity',
    icon: FileSearch,
    iconBg: 'bg-[#E6EBFF]',
    route: '/agents/log-monitoring',
  },
  {
    title: 'Vulnerability Scanner',
    subtitle: 'Discover security weaknesses',
    icon: ScanSearch,
    iconBg: 'bg-[#E6EBFF]',
    route: '/agents/vulnerability-scanner',
  },
  {
    title: 'Threat Intelligence',
    subtitle: 'Investigate cyber threats',
    icon: BrainCircuit,
    iconBg: 'bg-[#DDF5F0]',
    route: '/agents/threat-intelligence',
  },
  {
    title: 'Policy Checker',
    subtitle: 'Assess security compliance',
    icon: Scale,
    iconBg: 'bg-[#FFF0DC]',
    route: '/agents/policy-checker',
  },
  {
    title: 'Incident Response',
    subtitle: 'Plan defensive actions',
    icon: Siren,
    iconBg: 'bg-[#FCE7ED]',
    route: '/agents/incident-response',
  },
  {
    title: 'Analytics & Reports',
    subtitle: 'Review security insights',
    icon: TrendingUp,
    iconBg: 'bg-[#E5EEFF]',
    route: '/analytics',
  },
];

export function DashboardPage() {
  const { user } = useAuth();
  const [summary, setSummary] = useState<DashboardSummary | null>(null);
  const [loading, setLoading] = useState(true);

  useEffect(() => {
    api
      .dashboardSummary()
      .then(setSummary)
      .catch(() => setSummary(null))
      .finally(() => setLoading(false));
  }, []);

  const scrollToWorkspaces = () => {
    document.getElementById('workspaces-grid')?.scrollIntoView({ behavior: 'smooth' });
  };

  return (
    <Layout>
      <div className="space-y-7">
        {/* Hero Command Centre Card matching CyberGuard AI screenshot */}
        <section className="cg-card p-7 sm:p-9">
          <p className="text-[11px] sm:text-xs font-bold tracking-[0.12em] uppercase text-[#5D688A]">
            WELCOME TO YOUR SECURITY COMMAND CENTRE{user ? ` · ${user.full_name.toUpperCase()}` : ''}
          </p>
          <h1 className="mt-2.5 text-3xl sm:text-4xl font-extrabold tracking-tight text-[#222D50] max-w-2xl leading-[1.15]">
            Security, powered by intelligent agents.
          </h1>
          <p className="mt-3 text-base text-[#5D688A] font-medium">
            Detect. Investigate. Understand. Respond.
          </p>

          <div className="mt-6 flex flex-wrap items-center gap-3">
            <button
              onClick={scrollToWorkspaces}
              className="inline-flex items-center gap-2 px-5 py-3 rounded-2xl bg-[#E6EBFF] text-[#222D50] font-bold text-sm hover:bg-[#d8e0ff] transition-colors"
            >
              <span>Explore AI Agents</span>
              <ArrowRight className="w-4 h-4" />
            </button>
            <Link
              to="/agents/incident-response"
              className="inline-flex items-center gap-2 px-5 py-3 rounded-2xl bg-[#222D50] text-white font-semibold text-sm hover:bg-[#2d3b68] transition-colors"
            >
              <span>Launch Integrated Investigation</span>
              <ArrowRight className="w-4 h-4" />
            </Link>
          </div>
        </section>

        {/* Command Centre KPI Summary Strip */}
        <section className="grid grid-cols-2 lg:grid-cols-4 gap-4">
          <div className="cg-card p-5">
            <div className="flex items-center justify-between">
              <span className="text-xs font-semibold text-[#5D688A]">Total Scans</span>
              <div className="w-8 h-8 rounded-xl bg-[#E6EBFF] flex items-center justify-center">
                <Activity className="w-4 h-4 text-[#222D50]" />
              </div>
            </div>
            <div className="mt-2 text-2xl font-extrabold text-[#222D50]">
              {loading ? '—' : summary?.total_scans ?? 0}
            </div>
            <p className="text-[11px] text-[#5D688A] mt-0.5">Persisted investigations</p>
          </div>

          <div className="cg-card p-5">
            <div className="flex items-center justify-between">
              <span className="text-xs font-semibold text-[#5D688A]">Security Events</span>
              <div className="w-8 h-8 rounded-xl bg-[#E5EEFF] flex items-center justify-center">
                <FileSearch className="w-4 h-4 text-[#222D50]" />
              </div>
            </div>
            <div className="mt-2 text-2xl font-extrabold text-[#222D50]">
              {loading ? '—' : summary?.security_events_detected ?? 0}
            </div>
            <p className="text-[11px] text-[#5D688A] mt-0.5">Log anomalies flagged</p>
          </div>

          <div className="cg-card p-5">
            <div className="flex items-center justify-between">
              <span className="text-xs font-semibold text-[#5D688A]">Vulnerabilities</span>
              <div className="w-8 h-8 rounded-xl bg-[#FFF0DC] flex items-center justify-center">
                <AlertTriangle className="w-4 h-4 text-[#222D50]" />
              </div>
            </div>
            <div className="mt-2 text-2xl font-extrabold text-[#222D50]">
              {loading ? '—' : summary?.vulnerabilities_detected ?? 0}
            </div>
            <p className="text-[11px] text-[#5D688A] mt-0.5">Code, container &amp; deps</p>
          </div>

          <div className="cg-card p-5">
            <div className="flex items-center justify-between">
              <span className="text-xs font-semibold text-[#5D688A]">Critical Incidents</span>
              <div className="w-8 h-8 rounded-xl bg-[#FCE7ED] flex items-center justify-center">
                <ShieldAlert className="w-4 h-4 text-[#9D174D]" />
              </div>
            </div>
            <div className="mt-2 text-2xl font-extrabold text-[#222D50]">
              {loading ? '—' : summary?.critical_incident_count ?? 0}
            </div>
            <p className="text-[11px] text-[#5D688A] mt-0.5">P1 severity runs</p>
          </div>
        </section>

        {/* Your AI Workspaces (6 Separate Routes) */}
        <section id="workspaces-grid">
          <div className="flex items-center justify-between mb-4 px-1">
            <h2 className="text-xl font-bold text-[#222D50]">Your AI Workspaces</h2>
            <span className="text-xs text-[#5D688A]">Select an agent workspace to launch</span>
          </div>

          <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-3 gap-4 sm:gap-5">
            {WORKSPACES.map((ws) => {
              const Icon = ws.icon;
              return (
                <Link
                  key={ws.title}
                  to={ws.route}
                  className="cg-card cg-card-hover p-6 flex flex-col justify-between group"
                >
                  <div>
                    <div
                      className={`w-11 h-11 rounded-2xl ${ws.iconBg} flex items-center justify-center mb-4 group-hover:scale-105 transition-transform`}
                    >
                      <Icon className="w-5 h-5 text-[#222D50]" strokeWidth={2} />
                    </div>
                    <h3 className="text-lg font-bold text-[#222D50]">{ws.title}</h3>
                    <p className="mt-1 text-sm text-[#5D688A]">{ws.subtitle}</p>
                  </div>
                  <div className="mt-4 inline-flex items-center gap-1.5 text-xs font-bold text-[#222D50]/80 group-hover:text-[#222D50]">
                    <span>Open Workspace</span>
                    <ArrowRight className="w-3.5 h-3.5 group-hover:translate-x-0.5 transition-transform" />
                  </div>
                </Link>
              );
            })}
          </div>
        </section>

        {/* Recent Investigations & Agent Activity Summary */}
        <section className="grid grid-cols-1 lg:grid-cols-2 gap-5">
          <div className="cg-card p-6">
            <div className="flex items-center justify-between mb-4">
              <h3 className="text-base font-bold text-[#222D50]">Recent Investigation History</h3>
              <Link to="/analytics" className="text-xs font-bold text-[#222D50] hover:underline">
                View All →
              </Link>
            </div>
            {!summary || summary.recent_investigations.length === 0 ? (
              <div className="rounded-2xl bg-[#F0F2FA] p-5 text-sm text-[#5D688A]">
                No scans executed yet. Open any AI Workspace card above or run an Integrated
                Investigation to record your first security analysis.
              </div>
            ) : (
              <div className="space-y-3">
                {summary.recent_investigations.map((scan) => (
                  <div
                    key={scan.id}
                    className="flex items-center justify-between gap-3 p-3.5 rounded-2xl bg-[#F0F2FA]/75 border border-[#222D50]/5"
                  >
                    <div className="min-w-0">
                      <div className="text-sm font-bold text-[#222D50] truncate">{scan.title}</div>
                      <div className="text-xs text-[#5D688A] flex items-center gap-2 mt-0.5">
                        <span>{scan.agent_name}</span>
                        <span>·</span>
                        <span>{new Date(scan.created_at).toLocaleString()}</span>
                      </div>
                    </div>
                    <SeverityBadge severity={scan.overall_severity} />
                  </div>
                ))}
              </div>
            )}
          </div>

          <div className="cg-card p-6">
            <div className="flex items-center justify-between mb-4">
              <h3 className="text-base font-bold text-[#222D50]">Agent Activity Summary</h3>
              <Link to="/reports" className="text-xs font-bold text-[#222D50] hover:underline">
                PDF Reports →
              </Link>
            </div>
            {!summary || summary.agent_activity_summary.length === 0 ? (
              <div className="rounded-2xl bg-[#F0F2FA] p-5 text-sm text-[#5D688A]">
                Agent execution metrics will appear here automatically after running individual or
                orchestrated scans.
              </div>
            ) : (
              <div className="space-y-3">
                {summary.agent_activity_summary.map((item) => (
                  <div
                    key={item.agent_name}
                    className="flex items-center justify-between gap-3 p-3.5 rounded-2xl bg-[#F0F2FA]/75 border border-[#222D50]/5"
                  >
                    <div>
                      <div className="text-sm font-bold text-[#222D50]">{item.agent_name}</div>
                      <div className="text-xs text-[#5D688A] flex items-center gap-2 mt-0.5">
                        <Clock className="w-3 h-3" />
                        <span>Avg {item.avg_duration_ms} ms</span>
                        <span>·</span>
                        <span>{item.total_findings} findings</span>
                      </div>
                    </div>
                    <span className="px-3 py-1 rounded-full bg-[#E6EBFF] text-[#222D50] text-xs font-bold">
                      {item.executions} run{item.executions === 1 ? '' : 's'}
                    </span>
                  </div>
                ))}
              </div>
            )}
          </div>
        </section>
      </div>
    </Layout>
  );
}
