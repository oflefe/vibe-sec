import { Scan } from "./types";

const API_BASE_URL = process.env.NEXT_PUBLIC_API_BASE_URL || "http://localhost:8000";

export async function createScan(formData: FormData): Promise<Scan> {
  const response = await fetch(`${API_BASE_URL}/scans`, {
    method: "POST",
    body: formData
  });
  if (!response.ok) {
    throw new Error(await response.text());
  }
  return response.json();
}

export async function getScan(id: string): Promise<Scan> {
  const response = await fetch(`${API_BASE_URL}/scans/${id}`, { cache: "no-store" });
  if (!response.ok) {
    throw new Error("Scan not found");
  }
  return response.json();
}

export function reportUrl(id: string): string {
  return `${API_BASE_URL}/scans/${id}/report`;
}
