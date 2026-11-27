export type Verdict =
  "phishing" | "suspicious" | "benign" | "spam" | "inconclusive";
export type Summary = {
  subject: string;
  sender_domain: string;
  sender_reputation: string;
  auth: Record<string, string>;
  return_domain: string;
  reply_domain: string;
  received_hops: number;
  links: Record<string, string>[];
  attachments: Record<string, string | number>[];
};
export type Row = {
  analysis_id: string;
  created_at: string;
  verdict: Verdict;
  approval_status: string;
  summary: Summary;
  confidence: { level: string };
};
export type Report = Row & {
  mode: string;
  threat_score: number;
  rubric_version: string;
  evidence: Record<string, string>;
  indicators: {
    indicator_id: string;
    category: string;
    description: string;
    evidence_id: string;
    weight: number;
    reason: string;
  }[];
  knowledge_sources: Record<string, object>;
  recommended_actions: string[];
  missing_evidence: string[];
  assumptions: string[];
  user_notice: string;
  soc_note: string;
  revision: number;
};
export type Detail = {
  report: Report;
  events: { revision: number; actor: string; action: string; time: string }[];
  receipt: string | null;
};
export type Scenario = {
  id: string;
  name: string;
  expected: { verdict: string; indicators: string[] };
};
export class ApiError extends Error {
  constructor(
    public status: number,
    message: string,
  ) {
    super(message);
  }
}
export async function api<T>(path: string, body?: object): Promise<T> {
  const token = sessionStorage.getItem("mg-session");
  const res = await fetch("/api/v1/" + path, {
    method: body === undefined ? "GET" : "POST",
    headers: {
      "Content-Type": "application/json",
      ...(token ? { Authorization: "Bearer " + token } : {}),
    },
    body: body === undefined ? undefined : JSON.stringify(body),
  });
  const value = await res.json();
  if (!res.ok)
    throw new ApiError(
      res.status,
      value.error?.message || "Service unavailable",
    );
  return value as T;
}
export function stamp(value: string) {
  return new Date(value).toLocaleString(undefined, {
    month: "short",
    day: "numeric",
    hour: "2-digit",
    minute: "2-digit",
  });
}
