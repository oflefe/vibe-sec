import { ScanForm } from "@/components/ScanForm";

export default function Home() {
  return (
    <main>
      <section className="hero">
        <h1>Vibe App Security Scanner</h1>
        <p>First-pass scanner for AI-generated apps, Supabase/Firebase mistakes, exposed keys, unsafe CORS, public buckets, and source maps.</p>
      </section>
      <ScanForm />
      <p className="disclaimer">This is not a pentest. It catches common obvious risks.</p>
    </main>
  );
}
