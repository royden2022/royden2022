export function Logo({ size = 30 }: { size?: number }) {
  return (
    <svg viewBox="0 0 32 32" width={size} height={size} aria-hidden>
      <path d="M16 2 4 7v8c0 7.5 5.1 13.2 12 15 6.9-1.8 12-7.5 12-15V7z" fill="var(--accent)" />
      <path d="M16 10v12M10 16h12" stroke="#fff" strokeWidth="3" strokeLinecap="round" />
    </svg>
  );
}
