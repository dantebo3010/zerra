"use client";

import Link from "next/link";
import { usePathname } from "next/navigation";
import { Logo } from "./Eclipse";

const PAGES = [
  ["/dashboard", "Overview"],
  ["/dashboard/findings", "Findings"],
  ["/dashboard/scans", "Scans"],
  ["/dashboard/repositories", "Repositories"],
  ["/dashboard/runtime", "Runtime protection"],
  ["/dashboard/pentest", "API pentest"],
  ["/dashboard/settings", "Settings"],
];

export function DashboardNav() {
  const path = usePathname();
  return (
    <div className="border-b-2 border-ink bg-white lg:sticky lg:top-0 lg:h-dvh lg:w-60 lg:shrink-0 lg:border-r-2 lg:border-b-0">
      <Link href="/" aria-label="Zerra home" className="block px-5 pt-5 pb-3 lg:pb-8">
        <Logo />
      </Link>
      <nav aria-label="Dashboard" className="flex gap-1 overflow-x-auto px-3 pb-3 lg:flex-col">
        {PAGES.map(([href, label]) => (
          <Link
            key={href}
            href={href}
            aria-current={path === href ? "page" : undefined}
            className="rounded-lg px-3 py-2 text-sm font-semibold whitespace-nowrap hover:bg-paper aria-[current]:bg-ink aria-[current]:text-white"
          >
            {label}
          </Link>
        ))}
      </nav>
    </div>
  );
}
