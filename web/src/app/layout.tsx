import type { Metadata } from "next";
import "./globals.css";

export const metadata: Metadata = {
  title: "PhishGuard AI — Hybrid Phishing URL Detector & Sandbox",
  description: "Production Two-Tier Hybrid ML Phishing URL Detection with Isolated Playwright Sandbox & XAI",
};

export default function RootLayout({ children }: { children: React.ReactNode }) {
  return (
    <html lang="en" className="dark">
      <body className="min-h-screen antialiased selection:bg-cyan-500/30">{children}</body>
    </html>
  );
}
