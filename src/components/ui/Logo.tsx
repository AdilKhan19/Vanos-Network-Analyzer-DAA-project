export function LogoMark({ size = 28 }: { size?: number }) {
  return (
    <svg width={size} height={size} viewBox="0 0 32 32" fill="none" aria-hidden style={{ filter: 'drop-shadow(0 0 5px rgba(0,240,255,0.7))' }}>
      <path d="M16 1.5 29 9v14L16 30.5 3 23V9z" fill="#030712" stroke="rgb(var(--accent))" strokeWidth="1.3" />
      <path d="M9.5 11 16 22l6.5-11" stroke="rgb(var(--accent))" strokeWidth="2.4" strokeLinecap="square" strokeLinejoin="miter" />
      <path d="M13 11l3 5.2 3-5.2" stroke="rgb(var(--accent-2))" strokeWidth="1.4" strokeLinecap="square" strokeLinejoin="miter" />
      <circle cx="16" cy="16" r="1.5" fill="#ff0055" />
    </svg>
  )
}

export function Wordmark({ compact = false }: { compact?: boolean }) {
  return (
    <div className="flex items-center gap-2.5">
      <LogoMark />
      {!compact && (
        <div className="leading-none">
          <p className="neon-text font-display text-[16px] font-bold tracking-[0.3em] text-ink">VANOS</p>
          <p className="mt-1 text-[8.5px] font-medium tracking-[0.24em] text-accent/70">CYBER INTELLIGENCE</p>
        </div>
      )}
    </div>
  )
}
