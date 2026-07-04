import "./styles.css";
import type { Metadata } from "next";

export const metadata: Metadata = {
  title: "Vibe App Security Scanner",
  description: "First-pass security scanner for fast-built apps"
};

export default function RootLayout({ children }: { children: React.ReactNode }) {
  return (
    <html lang="en">
      <body>{children}</body>
    </html>
  );
}
