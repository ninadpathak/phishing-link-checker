/** Shared shapes between the collector (src/detonate.mjs), server and verdict. */

export interface RedirectHop {
  url: string;
  status: number;
  location?: string;
}

export interface FormInfo {
  action: string;
  method: string;
  hasPassword: boolean;
  hasCreditCard: boolean;
  crossDomain: boolean;
}

export interface Indicators {
  hasPasswordForm: boolean;
  hasCreditCardForm: boolean;
  formCrossDomain: boolean;
  brandMentioned: string[];
  brandDomainMismatch: boolean;
  ipLiteralHost: boolean;
  punycodeHost: boolean;
  userinfoInUrl: boolean;
  excessiveSubdomains: boolean;
  suspiciousTld: boolean;
  manyRedirects: boolean;
  insecureFinal: boolean;
}

export interface Evidence {
  inputUrl: string;
  finalUrl: string;
  finalDomain: string;
  redirects: RedirectHop[];
  httpStatus: number;
  title: string;
  metaRefresh?: string;
  canonical?: string;
  faviconHost?: string;
  forms: FormInfo[];
  indicators: Indicators;
  textSample: string;
  screenshotBase64?: string;
  collectedAt: string;
  error?: string;
}

export type VerdictLabel = "phishing" | "suspicious" | "legitimate";

export interface Verdict {
  verdict: VerdictLabel;
  confidence: number;
  reasons: string[];
  indicators: {
    credentialHarvesting: boolean;
    brandImpersonation: boolean;
    deceptiveUrl: boolean;
    suspiciousRedirects: boolean;
  };
}

export type JobStatus = "queued" | "running" | "done" | "error";

export interface JobEvent {
  t: number;
  level: "info" | "good" | "warn" | "bad";
  msg: string;
}

export interface Job {
  id: string;
  url: string;
  status: JobStatus;
  createdAt: number;
  finishedAt?: number;
  events: JobEvent[];
  detonationSandboxId?: string;
  detonationDestroyed?: boolean;
  evidence?: Evidence;
  verdict?: Verdict;
  error?: string;
}
