import type { Metadata } from "next";
import Link from "next/link";
import type { ReactNode } from "react";
import { DashboardNav } from "@/components/DashboardNav";
import { GITHUB } from "@/lib/format";
import { HOSTED } from "@/lib/hosted";

export const metadata: Metadata = { title: "Dashboard" };

export default function DashboardLayout({ children }: { children: ReactNode }) {
  return (
    <div className="lg:flex">
      <DashboardNav />
      <div className="min-w-0 grow">
        {HOSTED && (
          <p className="bg-sun px-5 py-2.5 text-sm font-medium sm:px-10">
            You are looking at a real scan of a sample project.{" "}
            <Link className="underline" href="/#try">
              Scan your own code
            </Link>{" "}
            or{" "}
            <a className="underline" href={`${GITHUB}#quick-start`}>
              install Zerra
            </a>
            .
          </p>
        )}
        <main className="max-w-6xl px-5 py-10 sm:px-10">{children}</main>
      </div>
    </div>
  );
}
