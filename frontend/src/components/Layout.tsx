import React from 'react';
import { Navbar } from './Navbar';

export function Layout({ children }: { children: React.ReactNode }) {
  return (
    <div className="min-h-screen flex flex-col bg-[#F0F2FA] text-[#222D50]">
      <Navbar />
      <main className="flex-1 max-w-6xl w-full mx-auto px-4 sm:px-6 py-7">
        {children}
      </main>
      <footer className="py-5 px-4 text-center text-xs text-[#6B7699]">
        CYBERGUARD AI – Intelligent Security Operations · Point-in-time Multi-Agent Analysis · Light Theme
      </footer>
    </div>
  );
}
