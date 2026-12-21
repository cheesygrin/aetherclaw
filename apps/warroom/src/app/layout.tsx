import type { Metadata } from 'next';
import './globals.css';

export const metadata: Metadata = {
  title: 'AETHERCLAW — OpenShell Autonomous War-Room',
  description:
    'OpenClaw-compatible autonomous gateway with NVIDIA OpenShell-style sandbox enforcement, two-key 60s approval leases, self-healing skill forge, and cryptographic flight-recorder replay.',
};

export default function RootLayout({ children }: { children: React.ReactNode }) {
  return (
    <html lang="en" className="dark">
      <body className="warroom-grid min-h-screen antialiased selection:bg-[#00F0FF]/25 selection:text-white">
        {children}
      </body>
    </html>
  );
}
