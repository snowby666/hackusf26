import type { Metadata, Viewport } from "next";
import { Inter, JetBrains_Mono } from "next/font/google";
import { ExternalLink, Hexagon } from "lucide-react";
import { ThemeProvider } from "@/components/theme-provider";
import { ThemeToggle } from "@/components/theme-toggle";
import { MobileNav } from "@/components/mobile-nav";
import "./globals.css";

const inter = Inter({
  variable: "--font-sans",
  subsets: ["latin"],
  display: "swap",
});

const jetbrainsMono = JetBrains_Mono({
  variable: "--font-mono",
  subsets: ["latin"],
  display: "swap",
});

export const viewport: Viewport = {
  width: "device-width",
  initialScale: 1,
  maximumScale: 1,
};

export const metadata: Metadata = {
  title: "SentinelHive — Autonomous AI Malware Analysis",
  description: "Upload any suspicious file. A full team of AI security specialists tears it apart — autonomously, collaboratively, and continuously.",
};

const NAV_LINKS = [
  { href: "/cases", label: "Cases" },
  { href: "/findings", label: "Findings" },
  { href: "/knowledge-base", label: "Knowledge Base" },
];

export default function RootLayout({
  children,
}: Readonly<{
  children: React.ReactNode;
}>) {
  return (
    <html lang="en" className={`${inter.variable} ${jetbrainsMono.variable}`} suppressHydrationWarning>
      <head>
        <script dangerouslySetInnerHTML={{ __html: `
          (function(){try{var t=localStorage.getItem('sh-theme')||'dark';
          var r=t==='system'?window.matchMedia('(prefers-color-scheme:dark)').matches?'dark':'light':t;
          document.documentElement.setAttribute('data-theme',r);
          if(r==='dark')document.documentElement.classList.add('dark');
          }catch(e){}})();
        `}} />
      </head>
      <body className="min-h-screen bg-[var(--bg-base)] text-[var(--text-primary)] antialiased">
        <ThemeProvider>
          <nav className="sticky top-0 z-50 border-b border-[var(--border-subtle)] bg-[var(--bg-base)]/95 backdrop-blur-md">
            <div className="mx-auto flex h-12 max-w-[1200px] items-center justify-between px-4 sm:px-5">
              <a href="/" className="flex items-center gap-2 text-[14px] font-medium tracking-[-0.01em]">
                <Hexagon size={18} className="text-[var(--accent)]" />
                <span>sentinel<span className="font-semibold">hive</span></span>
              </a>
              {/* Desktop nav */}
              <div className="hidden md:flex items-center gap-1">
                {NAV_LINKS.map(({ href, label }) => (
                  <a key={href} href={href}
                    className="rounded-md px-3 py-1.5 text-[13px] text-[var(--text-secondary)] hover:text-[var(--text-primary)] hover:bg-[var(--bg-elevated)] transition-colors">
                    {label}
                  </a>
                ))}
                <div className="mx-1.5 h-3.5 w-px bg-[var(--border-subtle)]" />
                <a href="https://api.sentinelhive.dev/docs" target="_blank" rel="noopener noreferrer"
                  className="flex items-center gap-1 rounded-md px-2.5 py-1.5 text-[12px] text-[var(--text-muted)] hover:text-[var(--text-secondary)] transition-colors">
                  API <ExternalLink size={10} />
                </a>
                <div className="mx-1 h-3.5 w-px bg-[var(--border-subtle)]" />
                <ThemeToggle />
              </div>
              {/* Mobile nav */}
              <div className="flex md:hidden items-center gap-2">
                <ThemeToggle />
                <MobileNav links={NAV_LINKS} />
              </div>
            </div>
          </nav>
          <main className="mx-auto max-w-[1200px] px-4 sm:px-5 py-6 sm:py-8">{children}</main>
        </ThemeProvider>
      </body>
    </html>
  );
}
