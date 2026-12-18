"use client";

import { useContext, useEffect, useState } from "react";
import { AppRouterContext } from "next/dist/shared/lib/app-router-context.shared-runtime";
import { QuickCreateModal } from "@/components/shared/QuickCreateModal";
import { AnalystWorkload } from "./AnalystWorkload";
import useSWR from "swr";
import Link from "next/link";
import toast from "react-hot-toast";
import { casesApi, type Case, type CasesResponse } from "@/lib/api";
import { clsx } from "clsx";
import { format } from "date-fns";
import { EmptyState, EmptyStateIcons } from "@/components/ui/EmptyState";
import { SavedViewsBar } from "@/components/saved-views/SavedViewsBar";
import { useLocale } from "@/components/i18n/LocaleProvider";
import { demoFallback } from "@/lib/demoFallback";

// WS-F3 — the saved-views API stores an opaque filter blob per view, so we
// flatten the three filter slices Cases tracks today into a single shape the
// bar can snapshot and replay. Nothing else in the view consumes this — it's
// purely the wire format between the bar and the local state setters.
type CaseFilterSnapshot = {
  status: Case["status"] | "all";
  severity: Case["severity"] | "all";
  search: string;
};

// ─── Mock Data ────────────────────────────────────────────────────────────────

// Deterministic mock data — no Date.now() or Math.random() to avoid SSR hydration mismatches.
const MOCK_CASE_BASE = new Date("2026-05-06T12:00:00Z").getTime();
const MOCK_CASES: Case[] = Array.from({ length: 18 }, (_, i) => ({
  id: `case-${1000 + i}`,
  title: [
    "Ransomware incident on finance workstations",
    "Suspected APT lateral movement campaign",
    "Credential stuffing attack against portal",
    "Data exfiltration via cloud storage abuse",
    "Supply chain compromise investigation",
    "Insider threat: anomalous data access",
    "Phishing campaign targeting executives",
    "Cryptominer on dev server cluster",
    "Brute-force attack on VPN endpoints",
    "Unauthorized cloud resource provisioning",
  ][i % 10],
  status: (["open", "in_progress", "resolved", "closed"] as Case["status"][])[i % 4],
  severity: (["critical", "high", "medium", "low"] as Case["severity"][])[i % 4],
  assignee: ["alice@company.com", "bob@company.com", "carol@company.com", undefined][i % 4],
  alertCount: ((i * 13 + 7) % 30) + 1,
  createdAt: new Date(MOCK_CASE_BASE - i * 7200000).toISOString(),
  updatedAt: new Date(MOCK_CASE_BASE - i * 1800000).toISOString(),
  tags: [
    ["ransomware", "finance"],
    ["apt", "lateral"],
    ["credential", "portal"],
    ["exfil", "cloud"],
  ][i % 4],
}));

// ─── Helpers ──────────────────────────────────────────────────────────────────

const SEVERITY_CONFIG = {
  critical: { label: "Critical", className: "text-red-400 bg-red-500/10 border-red-500/20" },
  high: { label: "High", className: "text-orange-400 bg-orange-500/10 border-orange-500/20" },
  medium: { label: "Medium", className: "text-yellow-400 bg-yellow-500/10 border-yellow-500/20" },
  low: { label: "Low", className: "text-blue-400 bg-blue-500/10 border-blue-500/20" },
};

// Keyed on the six states `aisoc_cases` permits. It used to name `open`,
// `in_progress` and `pending` -- all refused by the table's CHECK -- and omit
// the four a case actually passes through, so every real row fell through to
// the `?? STATUS_CONFIG.open` fallback below and the list showed every case
// as "Open" whatever it was.
const STATUS_CONFIG: Record<Case["status"], { label: string; className: string; dot: string }> = {
  new: {
    label: "New",
    className: "text-gray-300 bg-gray-700/50 border-gray-600/50",
    dot: "bg-gray-400",
  },
  triaged: {
    label: "Triaged",
    className: "text-sky-300 bg-sky-500/10 border-sky-500/20",
    dot: "bg-sky-400",
  },
  investigating: {
    label: "Investigating",
    className: "text-blue-300 bg-blue-500/10 border-blue-500/20",
    dot: "bg-blue-400 animate-pulse",
  },
  contained: {
    label: "Contained",
    className: "text-amber-300 bg-amber-500/10 border-amber-500/20",
    dot: "bg-amber-400",
  },
  resolved: {
    label: "Resolved",
    className: "text-green-300 bg-green-500/10 border-green-500/20",
    dot: "bg-green-400",
  },
  closed: {
    label: "Closed",
    className: "text-gray-500 bg-gray-800/50 border-gray-700/50",
    dot: "bg-gray-600",
  },
};

// ─── Case Card ────────────────────────────────────────────────────────────────

function CaseCard({ c }: { c: Case }) {
  const { t } = useLocale();
  const [openingSummary, setOpeningSummary] = useState(false);
  const sev = SEVERITY_CONFIG[c.severity] ?? SEVERITY_CONFIG.medium;
  // Defensive: if normalization missed an unexpected status string, fall back
  // to "open" styling so the entire list never blanks the page.
  const sts = STATUS_CONFIG[c.status] ?? STATUS_CONFIG.new;
  const displayId = c.caseNumber ?? `${c.id ?? ""}`.slice(-6);
  const detailHref = `/cases/${encodeURIComponent(c.caseNumber ?? c.id)}`;

  return (
    <div className="relative flex flex-col gap-2 bg-gray-900/60 border border-gray-800/60 rounded-xl p-5 hover:border-gray-700 hover:bg-gray-900/80 transition-all group">
      {/* Keep the action in flow even when case metadata wraps. */}
      <Link href={detailHref} className="block after:absolute after:inset-0 after:rounded-xl">
        <div className="flex flex-col gap-3 sm:flex-row sm:items-start sm:justify-between">
          <div className="flex-1 min-w-0">
            <div className="flex flex-wrap items-center gap-2 mb-2">
              <span
                className={clsx("text-xs font-medium px-2 py-0.5 rounded border", sev.className)}
              >
                {sev.label}
              </span>
              <span
                className={clsx(
                  "flex items-center gap-1 text-xs font-medium px-2 py-0.5 rounded border",
                  sts.className
                )}
              >
                <span className={clsx("w-1.5 h-1.5 rounded-full", sts.dot)} />
                {sts.label}
              </span>
            </div>
            <h3 className="text-sm font-medium text-gray-200 group-hover:text-white truncate">
              {c.title}
            </h3>
            <div className="flex flex-wrap items-center gap-x-3 gap-y-1 mt-2 break-all">
              <span className="text-xs text-gray-500">#{displayId}</span>
              <span className="text-xs text-gray-500">·</span>
              <span className="text-xs text-gray-500">{c.alertCount ?? 0} alerts</span>
              {c.assignee && (
                <>
                  <span className="text-xs text-gray-500">·</span>
                  <span className="text-xs text-gray-400">{c.assignee.split("@")[0]}</span>
                </>
              )}
            </div>
          </div>
          <div className="flex flex-wrap gap-2 sm:max-w-[40%] sm:flex-col sm:items-end sm:text-right">
            {/* A bare timestamp in the corner of a card says nothing about
                which event it marks. */}
            <p className="text-xs text-gray-500" title={t("cases.openedAt")} suppressHydrationWarning>
              {format(new Date(c.createdAt), "MMM dd, HH:mm")}
            </p>
            {c.tags && c.tags.length > 0 && (
              <div className="flex flex-wrap gap-1 break-all sm:justify-end">
                {c.tags.slice(0, 2).map((tag) => (
                  <span
                    key={tag}
                    className="text-xs text-gray-500 bg-gray-800 px-1.5 py-0.5 rounded"
                  >
                    {tag}
                  </span>
                ))}
              </div>
            )}
          </div>
        </div>
      </Link>
      <button
        type="button"
        aria-label={`Open summary for ${displayId}`}
        title="Open a print-ready case summary (HTML → Save as PDF)"
        disabled={openingSummary}
        onClick={async () => {
          setOpeningSummary(true);
          try {
            await casesApi.openAutoSummaryHtml(c.id);
          } catch (error) {
            toast.error(error instanceof Error ? error.message : "Summary unavailable");
          } finally {
            setOpeningSummary(false);
          }
        }}
        className="relative self-end text-xs text-blue-400 hover:underline disabled:opacity-50"
      >
        {openingSummary ? "Opening…" : "Open summary"}
      </button>
    </div>
  );
}

// ─── Main View ────────────────────────────────────────────────────────────────

type FilterStatus = Case["status"] | "all";
const PAGE_SIZE = 50;
const PROBE_LIMIT = PAGE_SIZE + 1;

export function CasesView() {
  const { t } = useLocale();
  const [statusFilter, setStatusFilter] = useState<FilterStatus>("all");
  const [severityFilter, setSeverityFilter] = useState<Case["severity"] | "all">("all");
  const [search, setSearch] = useState("");
  const [debouncedSearch, setDebouncedSearch] = useState("");
  const [offset, setOffset] = useState(0);

  useEffect(() => {
    const timer = setTimeout(() => setDebouncedSearch(search), 250);
    return () => clearTimeout(timer);
  }, [search]);

  // This view took an `initialCases` prop fed by a server-side fetch in
  // `cases/page.tsx`. That fetch sent no credential and a build-time tenant
  // id, so it returned one fixed tenant's cases to whoever loaded the page,
  // and it only returned anything at all because an uncredentialed request
  // resolved to a demo administrator. A server render has no session to
  // borrow, so it was removed rather than repaired; the list now loads
  // through the credentialed client on mount, under the caller's own
  // identity.
  const sampleCases = demoFallback<CasesResponse>({
    cases: MOCK_CASES,
    total: MOCK_CASES.length,
    page: 1,
    pageSize: MOCK_CASES.length,
  });

  // Optional rather than `useRouter()`: the view also renders outside a
  // mounted app router (server render, isolated tests), where the hook throws.
  const router = useContext(AppRouterContext);
  const [creating, setCreating] = useState(false);
  // Keep the status overview independent of the active filters and page.
  // An extra row tells us whether the 50 newest cases are just a sample.
  const overview = useSWR(["cases", "overview"], () => casesApi.list({ limit: PROBE_LIMIT }), {
    fallbackData: sampleCases,
    revalidateOnMount: true,
  });
  const searchPending = search !== debouncedSearch;
  const useOverview = statusFilter === "all" && severityFilter === "all" && !search && offset === 0;
  const results = useSWR(
    !useOverview && !searchPending ? ["cases", statusFilter, severityFilter, debouncedSearch, offset] : null,
    () => casesApi.list({
      status: statusFilter === "all" ? undefined : statusFilter,
      severity: severityFilter === "all" ? undefined : severityFilter,
      search: debouncedSearch || undefined,
      limit: PROBE_LIMIT,
      offset,
    }),
    {
      fallbackData: sampleCases && {
        ...sampleCases,
        cases: sampleCases.cases.filter((c) =>
          (statusFilter === "all" || c.status === statusFilter) &&
          (severityFilter === "all" || c.severity === severityFilter) &&
          c.title.toLowerCase().includes(search.toLowerCase())
        ).slice(offset, offset + PROBE_LIMIT),
      },
      revalidateOnMount: true,
    }
  );

  const { data: casesData, error, isLoading, mutate: refreshCases } = useOverview ? overview : results;
  const cases = casesData?.cases.slice(0, PAGE_SIZE) ?? [];
  const hasNext = (casesData?.cases.length ?? 0) > PAGE_SIZE;
  const resultsUnknown = searchPending || !!error || !casesData;
  const allCases = overview.data?.cases.slice(0, PAGE_SIZE) ?? [];
  const countsUnknown = !!overview.error || !overview.data;
  const countsSampled = !countsUnknown && (overview.data?.cases.length ?? 0) > PAGE_SIZE;
  const statCounts: Record<string, number | null> = countsUnknown
    ? { all: null, new: null, investigating: null, resolved: null, closed: null }
    : {
        all: allCases.length,
        new: allCases.filter((c) => c.status === "new").length,
        investigating: allCases.filter((c) => c.status === "investigating").length,
        resolved: allCases.filter((c) => c.status === "resolved").length,
        closed: allCases.filter((c) => c.status === "closed").length,
      };

  return (
    <div className="space-y-5">
      {/* Header */}
      <div className="flex items-center justify-between">
        <div>
          <h1 className="text-xl font-semibold text-gray-100">{t("cases.title")}</h1>
          <p className="text-sm text-gray-500 mt-0.5">
            Manage security investigations and incidents
          </p>
        </div>
        <div className="flex items-center gap-2">
          <button
            type="button"
            onClick={() => setCreating(true)}
            className="flex items-center gap-2 bg-blue-600 hover:bg-blue-500 text-white text-sm font-medium px-4 py-2 rounded-lg"
          >
            <svg className="w-4 h-4" fill="none" viewBox="0 0 24 24" stroke="currentColor" aria-hidden="true">
              <path
                strokeLinecap="round"
                strokeLinejoin="round"
                strokeWidth={2}
                d="M12 4v16m8-8H4"
              />
            </svg>
            New Case
          </button>
          <QuickCreateModal
            open={creating}
            heading="New case"
            submitLabel="Create case"
            allowInfo={false}
            descriptionPlaceholder="What happened, and how it was reported"
            onClose={() => setCreating(false)}
            onSubmit={async ({ title, description, severity }) => {
              const created = await casesApi.create({
                title,
                description: description || undefined,
                severity: severity === "info" ? "low" : severity,
              });
              toast.success(`Created ${created.caseNumber ?? "case"}`);
              setCreating(false);
              void overview.mutate();
              if (!useOverview) void refreshCases();
              router?.push(`/cases/${created.id}`);
            }}
          />
        </div>
      </div>

      {/* Depth 9.3 — who is carrying what. Its own fetch, so a workload
          failure does not blank the case list and a case-list failure does
          not blank the workload. */}
      <AnalystWorkload />

      {/* Stats */}
      {countsSampled && (
        <p id="case-count-scope" className="text-xs text-gray-400">Status counts show only the {PAGE_SIZE} newest cases.</p>
      )}
      <div className="grid grid-cols-5 gap-3" role="group" aria-label="Case status counts" aria-describedby={countsSampled ? "case-count-scope" : undefined}>
        {/*
          Five tabs for a five-column grid, naming states that exist. These
          were `open` and `in_progress`, which `aisoc_cases` forbids, so both
          counters read zero on every deployment and neither filter returned
          anything. `triaged` and `contained` show on each row rather than as
          their own tab.
        */}
        {(["all", "new", "investigating", "resolved", "closed"] as const).map((s) => {
          return (
            <button
              key={s}
              aria-pressed={statusFilter === s}
              onClick={() => { setStatusFilter(s); setOffset(0); }}
              className={clsx(
                "bg-gray-900/60 border rounded-xl p-4 text-left transition-all",
                statusFilter === s
                  ? "border-blue-500/50 bg-blue-500/5"
                  : "border-gray-800/60 hover:border-gray-700"
              )}
            >
              <p
                className={clsx(
                  "text-2xl font-bold",
                  statCounts[s] === null ? "text-gray-600" : "text-gray-100"
                )}
              >
                {statCounts[s] === null ? "—" : statCounts[s]}
              </p>
              <p className="text-xs text-gray-500 mt-0.5 capitalize">
                {s === "all" ? "All Cases" : s.replace("_", " ")}
              </p>
            </button>
          );
        })}
      </div>

      {/*
        WS-F3 — saved views. Cases keeps three slices of filter state, so we
        synthesize a single object for the bar and unpack it on apply. We
        spread defaults to be defensive against older saved-view payloads
        that might be missing newer keys.
      */}
      <SavedViewsBar<CaseFilterSnapshot>
        viewType="cases"
        filters={{
          status: statusFilter,
          severity: severityFilter,
          search,
        }}
        onApply={(applied) => {
          setStatusFilter(applied.status ?? "all");
          setSeverityFilter(applied.severity ?? "all");
          setSearch(applied.search ?? "");
          setOffset(0);
        }}
      />

      {/* Filters */}
      <div className="flex items-center gap-3">
        <div className="relative flex-1 max-w-sm">
          <svg
            className="absolute left-3 top-1/2 -translate-y-1/2 w-4 h-4 text-gray-500"
            fill="none"
            viewBox="0 0 24 24"
            stroke="currentColor"
          >
            <path
              strokeLinecap="round"
              strokeLinejoin="round"
              strokeWidth={2}
              d="M21 21l-6-6m2-5a7 7 0 11-14 0 7 7 0 0114 0z"
            />
          </svg>
          <input
            type="text"
            value={search}
            onChange={(e) => { setSearch(e.target.value); setOffset(0); }}
            placeholder="Search cases…"
            // The placeholder disappears the moment anything is typed, so
            // it is not a label. This one is, and it translates.
            aria-label={t("common.search")}
            className="w-full pl-9 pr-4 py-2 bg-gray-900/60 border border-gray-800 rounded-lg text-sm text-gray-300 placeholder-gray-600 focus:outline-none focus:border-blue-500/50"
          />
        </div>

        {/* The visible text is inside the options, so a screen reader
            announces the current value with no idea what it selects.
            `aria-label` rather than a visible `<label>`: the control sits
            in a filter row whose meaning is carried by the options
            themselves for a sighted reader. */}
        <select
          aria-label="Filter cases by severity"
          value={severityFilter}
          onChange={(e) => { setSeverityFilter(e.target.value as Case["severity"] | "all"); setOffset(0); }}
          className="bg-gray-900/60 border border-gray-800 rounded-lg text-sm text-gray-400 px-3 py-2 focus:outline-none focus:border-blue-500/50"
        >
          <option value="all">All Severities</option>
          <option value="critical">Critical</option>
          <option value="high">High</option>
          <option value="medium">Medium</option>
          <option value="low">Low</option>
        </select>

        <span className="text-xs text-gray-500" aria-live="polite">
          {resultsUnknown ? "— cases" : cases.length > 0 && (offset > 0 || hasNext)
            ? `Showing ${offset + 1}–${offset + cases.length} cases`
            : `${cases.length} cases`}
        </span>
      </div>

      {(offset > 0 || (!resultsUnknown && hasNext)) && (
        <nav className="flex items-center gap-3 text-sm" aria-label="Case pages">
          <button type="button" className="rounded border border-gray-700 px-3 py-1 disabled:opacity-50"
            disabled={offset === 0} onClick={() => setOffset((current) => Math.max(0, current - PAGE_SIZE))}>
            Previous page
          </button>
          <span aria-live="polite" className="text-gray-400">Page {offset / PAGE_SIZE + 1}</span>
          <button type="button" className="rounded border border-gray-700 px-3 py-1 disabled:opacity-50"
            disabled={resultsUnknown || isLoading || !hasNext} onClick={() => setOffset((current) => current + PAGE_SIZE)}>
            Next page
          </button>
        </nav>
      )}

      {/* Cases List */}
      {isLoading || searchPending ? (
        <div className="flex items-center justify-center h-48">
          <div className="w-6 h-6 border-2 border-blue-500/30 border-t-blue-500 rounded-full animate-spin" />
        </div>
      ) : error ? (
        <EmptyState
          icon={EmptyStateIcons.case}
          title={t("cases.loadFailed")}
          description="The case service did not answer. This is not a report that no cases exist — retry, or check the API is reachable."
          action={
            <button type="button" onClick={() => void refreshCases().catch(() => {})}
              className="rounded border border-blue-500/40 bg-blue-500/10 px-3 py-1.5 text-xs text-blue-300 hover:bg-blue-500/20">
              Retry
            </button>
          }
        />
      ) : cases.length === 0 && offset > 0 ? (
        <EmptyState
          icon={EmptyStateIcons.search}
          title="No cases on this page"
          description="The case list may have changed. Return to a previous page to see the remaining cases."
        />
      ) : cases.length === 0 ? (
        // WS-F5 — distinguish "filter miss" from "no cases ever". The former
        // gets a "clear filters" CTA; the latter explains what cases are and
        // where they come from so a brand-new tenant doesn't think it's broken.
        statusFilter !== "all" || severityFilter !== "all" || search ? (
          <EmptyState
            icon={EmptyStateIcons.search}
            title="No cases match these filters"
            description="Try clearing the status, severity, or search filter to widen the view."
            action={
              <button
                onClick={() => {
                  setStatusFilter("all");
                  setSeverityFilter("all");
                  setSearch("");
                  setOffset(0);
                }}
                className="text-xs px-3 py-1.5 rounded-md border border-blue-500/40 bg-blue-500/10 text-blue-300 hover:bg-blue-500/20 transition-colors"
              >
                Clear filters
              </button>
            }
          />
        ) : (
          <EmptyState
            icon={EmptyStateIcons.case}
            title={t("cases.empty")}
            description="Cases bundle related alerts, evidence, and analyst notes into a single investigation. Promote alerts to a case from the Alerts tab, or click ‘New Case’ to start a manual investigation."
          />
        )
      ) : (
        // Leave enough scroll room to clear the fixed Copilot launcher.
        <div className="grid grid-cols-1 gap-3 pb-12">
          {cases.map((c) => (
            <CaseCard key={c.id} c={c} />
          ))}
        </div>
      )}
    </div>
  );
}
