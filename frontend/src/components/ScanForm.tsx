"use client";

import { useRouter } from "next/navigation";
import { FormEvent, useState } from "react";
import { createScan } from "@/lib/api";

export function ScanForm() {
  const router = useRouter();
  const [error, setError] = useState("");
  const [loading, setLoading] = useState(false);

  async function submitScan(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    setError("");
    setLoading(true);
    const form = new FormData(event.currentTarget);
    try {
      const scan = await createScan(form);
      router.push(`/scans/${scan.id}`);
    } catch (caught) {
      setError(caught instanceof Error ? caught.message : "Scan failed");
    } finally {
      setLoading(false);
    }
  }

  return (
    <form className="panel" onSubmit={submitScan}>
      <label>
        GitHub repo URL
        <input name="github_repo_url" placeholder="https://github.com/example/app" />
      </label>
      <label>
        ZIP repo upload
        <input name="zip_file" type="file" accept=".zip" />
      </label>
      <label>
        Deployed URL
        <input name="deployed_url" placeholder="https://example.com" />
      </label>
      <button disabled={loading}>{loading ? "Scanning..." : "Start scan"}</button>
      {error ? <p className="error">{error}</p> : null}
    </form>
  );
}
