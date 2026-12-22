import type { Metadata, Viewport } from "next";
import { Archivo } from "next/font/google";
import type { ReactNode } from "react";
import "./globals.css";

const archivo = Archivo({ subsets: ["latin"], axes: ["wdth"], variable: "--font-archivo" });

const description =
  "Zerra scans code, dependencies and settings for security problems, then opens pull requests that fix them. Open source and self-hosted.";

export const metadata: Metadata = {
  metadataBase: new URL("https://zerra-dev.vercel.app"),
  title: { default: "Zerra: security that checks every commit", template: "%s | Zerra" },
  description,
  openGraph: { title: "Zerra", description, url: "/", siteName: "Zerra", type: "website" },
};

export const viewport: Viewport = { themeColor: "#f8f8fa" };

export default function RootLayout({ children }: { children: ReactNode }) {
  return (
    <html lang="en" className={archivo.variable}>
      <body className="font-sans antialiased">{children}</body>
    </html>
  );
}
