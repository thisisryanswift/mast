export function Logo({ className = "h-7 w-7" }: { className?: string }) {
  return (
    <svg viewBox="0 0 32 32" className={className} aria-hidden>
      <rect width="32" height="32" rx="8" fill="#111317" stroke="#313741" />
      <path d="M16 5v22M9 11l7-6 7 6" stroke="#7c9cff" strokeWidth="2.2" fill="none" strokeLinecap="round" strokeLinejoin="round" />
      <path d="M10 21h12" stroke="#34d399" strokeWidth="2.2" strokeLinecap="round" />
    </svg>
  );
}

export function Wordmark() {
  return (
    <span className="inline-flex items-center gap-2">
      <Logo />
      <span className="text-[15px] font-semibold tracking-tight">MAST</span>
    </span>
  );
}
