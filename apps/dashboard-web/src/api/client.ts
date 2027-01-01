import type { ApiErrorBody } from "./types";

export class ApiError extends Error {
  status: number;
  code: string;
  remediation: string;

  constructor(status: number, code: string, message: string, remediation = "") {
    super(message);
    this.name = "ApiError";
    this.status = status;
    this.code = code;
    this.remediation = remediation;
  }
}

export function getSessionToken(): string {
  const meta = document.querySelector<HTMLMetaElement>('meta[name="vetlock-token"]');
  return meta?.content ?? "";
}

export async function apiFetch<T>(path: string, init: RequestInit = {}): Promise<T> {
  const headers = new Headers(init.headers);
  const token = getSessionToken();
  if (token) {
    headers.set("X-VetLock-Token", token);
  }
  if (init.body && !headers.has("Content-Type")) {
    headers.set("Content-Type", "application/json");
  }
  const response = await fetch(path, {
    ...init,
    headers,
    credentials: "same-origin",
  });
  if (!response.ok) {
    let body: ApiErrorBody | null = null;
    try {
      body = (await response.json()) as ApiErrorBody;
    } catch {
      body = null;
    }
    throw new ApiError(
      response.status,
      body?.error?.code ?? "HTTP_ERROR",
      body?.error?.message ?? `Request failed with status ${response.status}`,
      body?.error?.remediation ?? "",
    );
  }
  return (await response.json()) as T;
}

export async function downloadReport(scanId: number, format: "json" | "sarif"): Promise<void> {
  const headers = new Headers();
  const token = getSessionToken();
  if (token) {
    headers.set("X-VetLock-Token", token);
  }
  const response = await fetch(`/api/v1/reports/${scanId}/${format}`, {
    headers,
    credentials: "same-origin",
  });
  if (!response.ok) {
    throw new ApiError(response.status, "DOWNLOAD_FAILED", `Failed to download ${format} report.`);
  }
  const blob = await response.blob();
  const url = URL.createObjectURL(blob);
  const anchor = document.createElement("a");
  anchor.href = url;
  anchor.download = `vetlock-scan-${scanId}.${format}`;
  document.body.appendChild(anchor);
  anchor.click();
  anchor.remove();
  URL.revokeObjectURL(url);
}
