import { Link } from 'react-router-dom';
import { ArrowRight, CheckCircle2, Cpu, Database, GitBranch, ShieldAlert } from 'lucide-react';
import { Layout } from '../components/Layout';
import { useAuth } from '../context/AuthContext';

export function AboutPage() {
  const { user } = useAuth();

  return (
    <Layout>
      <div className="space-y-6">
        <section className="cg-card p-7 sm:p-9">
          <p className="text-xs font-bold uppercase tracking-widest text-[#5D688A] mb-2">
            ABOUT CYBERGUARD AI
          </p>
          <h1 className="text-2xl sm:text-4xl font-extrabold text-[#222D50]">
            Autonomous Multi-Agent AI Framework for Cybersecurity Operations
          </h1>
          <p className="mt-3 text-sm sm:text-base text-[#5D688A] max-w-3xl leading-relaxed">
            CYBERGUARD AI transforms a modular Python &amp; LangGraph multi-agent pipeline into an
            authenticated, persistent Security Operations platform designed for transparent detection,
            RAG-grounded investigation, compliance mapping, and explainable incident response.
          </p>
        </section>

        {/* Architecture Flow */}
        <section className="cg-card p-6 sm:p-8">
          <div className="flex items-center gap-2.5 mb-4">
            <div className="w-9 h-9 rounded-xl bg-[#E6EBFF] flex items-center justify-center">
              <GitBranch className="w-4 h-4 text-[#222D50]" />
            </div>
            <h2 className="text-lg font-bold text-[#222D50]">LangGraph Fan-Out / Fan-In Orchestration</h2>
          </div>

          <div className="grid grid-cols-1 md:grid-cols-5 gap-3 text-center">
            <div className="rounded-2xl bg-[#E6EBFF]/60 p-4 border border-[#222D50]/10">
              <div className="text-[11px] font-bold uppercase text-[#5D688A]">Branch 1 (Parallel)</div>
              <div className="font-bold text-sm text-[#222D50] mt-1">1. Log Monitoring</div>
              <p className="text-xs text-[#5D688A] mt-1">Regex rules + ML IsolationForest &amp; RandomForest</p>
            </div>
            <div className="rounded-2xl bg-[#E6EBFF]/60 p-4 border border-[#222D50]/10">
              <div className="text-[11px] font-bold uppercase text-[#5D688A]">Branch 2 (Parallel)</div>
              <div className="font-bold text-sm text-[#222D50] mt-1">2. Vuln Scanner</div>
              <p className="text-xs text-[#5D688A] mt-1">SAST, Dockerfile, and dependency version checks</p>
            </div>
            <div className="rounded-2xl bg-[#DDF5F0]/80 p-4 border border-[#222D50]/10">
              <div className="text-[11px] font-bold uppercase text-[#5D688A]">Fan-In Join</div>
              <div className="font-bold text-sm text-[#222D50] mt-1">3. Threat Intel</div>
              <p className="text-xs text-[#5D688A] mt-1">RAG CVE &amp; advisory correlation</p>
            </div>
            <div className="rounded-2xl bg-[#FFF0DC]/80 p-4 border border-[#222D50]/10">
              <div className="text-[11px] font-bold uppercase text-[#5D688A]">Compliance</div>
              <div className="font-bold text-sm text-[#222D50] mt-1">4. Policy Checker</div>
              <p className="text-xs text-[#5D688A] mt-1">ISO 27001, NIST CSF &amp; SOC 2 mapping</p>
            </div>
            <div className="rounded-2xl bg-[#FCE7ED]/80 p-4 border border-[#222D50]/10">
              <div className="text-[11px] font-bold uppercase text-[#5D688A]">Synthesis</div>
              <div className="font-bold text-sm text-[#222D50] mt-1">5. Incident Response</div>
              <p className="text-xs text-[#5D688A] mt-1">Explainable priority &amp; response plan</p>
            </div>
          </div>
        </section>

        {/* Technical Stack & Honest Scope Disclosures */}
        <div className="grid grid-cols-1 md:grid-cols-2 gap-5">
          <section className="cg-card p-6">
            <div className="flex items-center gap-2.5 mb-3">
              <div className="w-9 h-9 rounded-xl bg-[#E5EEFF] flex items-center justify-center">
                <Database className="w-4 h-4 text-[#222D50]" />
              </div>
              <h2 className="text-base font-bold text-[#222D50]">Demo Mode vs. Live Mode</h2>
            </div>
            <ul className="space-y-2.5 text-sm text-[#5D688A]">
              <li className="flex items-start gap-2">
                <CheckCircle2 className="w-4 h-4 text-[#222D50] mt-0.5 shrink-0" />
                <span>
                  <strong className="text-[#222D50]">Demo Mode (Offline):</strong> Uses deterministic
                  templated synthesis and standard-library TF-IDF cosine similarity retrieval over local
                  JSON/Markdown knowledge bases with zero API costs.
                </span>
              </li>
              <li className="flex items-start gap-2">
                <CheckCircle2 className="w-4 h-4 text-[#222D50] mt-0.5 shrink-0" />
                <span>
                  <strong className="text-[#222D50]">Live Mode (OpenRouter + LanceDB):</strong> When{' '}
                  <code className="px-1.5 py-0.5 rounded bg-[#E6EBFF] text-[#222D50] text-xs">
                    OPENROUTER_API_KEY
                  </code>{' '}
                  is configured, embeddings and vector similarity search run via LanceDB with metadata
                  filtering and LLM synthesis.
                </span>
              </li>
            </ul>
          </section>

          <section className="cg-card p-6">
            <div className="flex items-center gap-2.5 mb-3">
              <div className="w-9 h-9 rounded-xl bg-[#FCE7ED] flex items-center justify-center">
                <ShieldAlert className="w-4 h-4 text-[#222D50]" />
              </div>
              <h2 className="text-base font-bold text-[#222D50]">Scope &amp; Safety Guarantees</h2>
            </div>
            <ul className="space-y-2.5 text-sm text-[#5D688A]">
              <li className="flex items-start gap-2">
                <Cpu className="w-4 h-4 text-[#222D50] mt-0.5 shrink-0" />
                <span>
                  <strong className="text-[#222D50]">Point-in-time analysis:</strong> Scans analyze
                  submitted logs and source artifacts at run time rather than acting as a continuous
                  kernel/SIEM agent.
                </span>
              </li>
              <li className="flex items-start gap-2">
                <Cpu className="w-4 h-4 text-[#222D50] mt-0.5 shrink-0" />
                <span>
                  <strong className="text-[#222D50]">Non-destructive advisory:</strong> Incident
                  Response generates actionable playbooks and never executes destructive firewall or OS
                  commands automatically.
                </span>
              </li>
              <li className="flex items-start gap-2">
                <Cpu className="w-4 h-4 text-[#222D50] mt-0.5 shrink-0" />
                <span>
                  <strong className="text-[#222D50]">Curated local threat KB:</strong> Offline threat
                  intelligence reflects the local CVE database, not live external threat feeds.
                </span>
              </li>
            </ul>
          </section>
        </div>

        <div className="flex justify-end">
          <Link
            to={user ? '/dashboard' : '/signup'}
            className="inline-flex items-center gap-2 px-6 py-3 rounded-2xl bg-[#222D50] text-white font-semibold text-sm hover:bg-[#2d3b68] transition-colors"
          >
            <span>{user ? 'Return to Command Centre' : 'Get Started with CyberGuard AI'}</span>
            <ArrowRight className="w-4 h-4" />
          </Link>
        </div>
      </div>
    </Layout>
  );
}
