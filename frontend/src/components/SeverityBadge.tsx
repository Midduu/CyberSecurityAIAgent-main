export function SeverityBadge({ severity }: { severity: string }) {
  const s = (severity || 'INFO').toUpperCase();
  const styles: Record<string, string> = {
    CRITICAL: 'bg-[#FCE7ED] text-[#9D174D] border border-[#FBCFE8]',
    HIGH: 'bg-[#FFF0DC] text-[#9A3412] border border-[#FDE68A]',
    MEDIUM: 'bg-[#E6EBFF] text-[#222D50] border border-[#C7D2FE]',
    LOW: 'bg-[#DDF5F0] text-[#115E59] border border-[#99F6E4]',
    INFO: 'bg-[#E5EEFF] text-[#3B4A73] border border-[#DBEAFE]',
  };
  return (
    <span className={`inline-flex items-center px-2.5 py-0.5 rounded-full text-xs font-bold tracking-wide ${styles[s] || styles.INFO}`}>
      {s}
    </span>
  );
}
