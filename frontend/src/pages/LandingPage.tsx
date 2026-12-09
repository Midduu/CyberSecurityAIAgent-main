import { Link } from 'react-router-dom';
import {
  Activity,
  ArrowRight,
  BrainCircuit,
  FileSearch,
  Scale,
  ScanSearch,
  ShieldCheck,
  Siren,
  TrendingUp,
} from 'lucide-react';
import { Layout } from '../components/Layout';
import { useAuth } from '../context/AuthContext';

const WORKSPACE_CARDS = [
  {
    title: 'Log Monitoring',
    subtitle: 'Identify suspicious activity',
    icon: FileSearch,
    bg: 'bg-[#E6EBFF]',
    to: '/agents/log-monitoring',
  },
  {
    title: 'Vulnerability Scanner',
    subtitle: 'Discover security weaknesses',
    icon: ScanSearch,
    bg: 'bg-[#E6EBFF]',
    to: '/agents/vulnerability-scanner',
  },
  {
    title: 'Threat Intelligence',
    subtitle: 'Investigate cyber threats',
    icon: BrainCircuit,
    bg: 'bg-[#DDF5F0]',
    to: '/agents/threat-intelligence',
  },
  {
    title: 'Policy Checker',
    subtitle: 'Assess security compliance',
    icon: Scale,
    bg: 'bg-[#FFF0DC]',
    to: '/agents/policy-checker',
  },
  {
    title: 'Incident Response',
    subtitle: 'Plan defensive actions',
    icon: Siren,
    bg: 'bg-[#FCE7ED]',
    to: '/agents/incident-response',
  },
  {
    title: 'Analytics & Reports',
    subtitle: 'Review security insights',
    icon: TrendingUp,
    bg: 'bg-[#E5EEFF]',
    to: '/analytics',
  },
];

export function LandingPage() {
  const { user } = useAuth();

  return (
    <Layout>
      <div className="space-y-8">
        {/* Primary Hero Card matching CyberGuard AI visual reference */}
        <section className="cg-card p-7 sm:p-10">
          <p className="text-[11px] sm:text-xs font-bold tracking-[0.12em] uppercase text-[#5D688A] mb-3">
            WELCOME TO YOUR SECURITY COMMAND CENTRE
          </p>
          <h1 className="text-3xl sm:text-5xl font-extrabold tracking-tight text-[#222D50] max-w-2xl leading-[1.12]">
            Security, powered by intelligent agents.
          </h1>
          <p className="mt-4 text-base sm:text-lg text-[#5D688A] font-medium">
            Detect. Investigate. Understand. Respond.
          </p>

          <div className="mt-7 flex flex-wrap items-center gap-3">
            <Link
              to={user ? '/dashboard' : '/login'}
              className="inline-flex items-center gap-2 px-6 py-3 rounded-2xl bg-[#E6EBFF] text-[#222D50] font-bold text-sm sm:text-base hover:bg-[#d8e0ff] transition-colors shadow-sm"
            >
              <span>Explore AI Agents</span>
              <ArrowRight className="w-4 h-4" />
            </Link>
            {!user && (
              <Link
                to="/signup"
                className="inline-flex items-center gap-2 px-6 py-3 rounded-2xl bg-[#222D50] text-white font-semibold text-sm sm:text-base hover:bg-[#2d3b68] transition-colors shadow-sm"
              >
                <span>Create Analyst Account</span>
              </Link>
            )}
            <Link
              to="/about"
              className="inline-flex items-center gap-2 px-5 py-3 rounded-2xl bg-white border border-[#222D50]/10 text-[#222D50] font-semibold text-sm hover:bg-[#F0F2FA] transition-colors"
            >
              <span>Platform Architecture</span>
            </Link>
          </div>
        </section>

        {/* Your AI Workspaces Grid */}
        <section>
          <div className="flex items-center justify-between mb-4 px-1">
            <h2 className="text-xl font-bold text-[#222D50]">Your AI Workspaces</h2>
            <span className="text-xs font-medium text-[#5D688A]">
              5 Specialized Agents + Analytics
            </span>
          </div>

          <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-3 gap-4 sm:gap-5">
            {WORKSPACE_CARDS.map((card) => {
              const Icon = card.icon;
              return (
                <Link
                  key={card.title}
                  to={user ? card.to : '/login'}
                  className="cg-card cg-card-hover p-6 flex flex-col justify-between group"
                >
                  <div>
                    <div
                      className={`w-11 h-11 rounded-2xl ${card.bg} flex items-center justify-center mb-4 group-hover:scale-105 transition-transform`}
                    >
                      <Icon className="w-5 h-5 text-[#222D50]" strokeWidth={2} />
                    </div>
                    <h3 className="text-lg font-bold text-[#222D50] leading-snug">
                      {card.title}
                    </h3>
                    <p className="mt-1.5 text-sm text-[#5D688A]">{card.subtitle}</p>
                  </div>
                  <div className="mt-4 inline-flex items-center gap-1.5 text-xs font-bold text-[#222D50]/80 group-hover:text-[#222D50]">
                    <span>{user ? 'Open Workspace' : 'Sign in to Launch'}</span>
                    <ArrowRight className="w-3.5 h-3.5 group-hover:translate-x-0.5 transition-transform" />
                  </div>
                </Link>
              );
            })}
          </div>
        </section>

        {/* Multi-Agent Capabilities Strip */}
        <section className="grid grid-cols-1 md:grid-cols-3 gap-4">
          <div className="cg-card p-5">
            <div className="flex items-center gap-2.5 mb-2">
              <div className="w-8 h-8 rounded-xl bg-[#E6EBFF] flex items-center justify-center">
                <Activity className="w-4 h-4 text-[#222D50]" />
              </div>
              <h3 className="font-bold text-sm text-[#222D50]">LangGraph Orchestration</h3>
            </div>
            <p className="text-xs text-[#5D688A] leading-relaxed">
              Executes Log Monitoring and Vulnerability Scanning concurrently, then fans in to Threat
              Intelligence, Policy Checking, and Incident Response with full step tracing.
            </p>
          </div>
          <div className="cg-card p-5">
            <div className="flex items-center gap-2.5 mb-2">
              <div className="w-8 h-8 rounded-xl bg-[#DDF5F0] flex items-center justify-center">
                <BrainCircuit className="w-4 h-4 text-[#222D50]" />
              </div>
              <h3 className="font-bold text-sm text-[#222D50]">Dual RAG + ML Detection</h3>
            </div>
            <p className="text-xs text-[#5D688A] leading-relaxed">
              Combines deterministic regex/SAST with scikit-learn ML anomaly detection, local TF-IDF
              RAG, and LanceDB vector search with OpenRouter LLM integration.
            </p>
          </div>
          <div className="cg-card p-5">
            <div className="flex items-center gap-2.5 mb-2">
              <div className="w-8 h-8 rounded-xl bg-[#FFF0DC] flex items-center justify-center">
                <ShieldCheck className="w-4 h-4 text-[#222D50]" />
              </div>
              <h3 className="font-bold text-sm text-[#222D50]">Compliance & PDF Reports</h3>
            </div>
            <p className="text-xs text-[#5D688A] leading-relaxed">
              Maps findings to ISO 27001, NIST CSF, and SOC 2 excerpts, persists investigation
              history in SQLite, and exports audit-ready downloadable PDF incident reports.
            </p>
          </div>
        </section>
      </div>
    </Layout>
  );
}
