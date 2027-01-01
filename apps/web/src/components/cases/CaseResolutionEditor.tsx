"use client";

import { useLayoutEffect, useRef, useState } from "react";
import toast from "react-hot-toast";
import { useSWRConfig } from "swr";
import { ApiError, casesApi, type Case } from "@/lib/api";
import { canUseDemoData } from "@/lib/demoFallback";

type EditorState = { draft?: { text: string }; saving?: boolean };

export function compareServerTimes(a: string, b: string): number | null {
  if (typeof a !== "string" || typeof b !== "string") return null;
  const aMillis = Date.parse(a);
  const bMillis = Date.parse(b);
  if (!Number.isFinite(aMillis) || !Number.isFinite(bMillis)) return null;
  if (aMillis !== bMillis) return aMillis - bMillis;
  // The API timestamps can have microseconds; Date.parse drops them.
  const submillis = (value: string) =>
    Number((value.match(/\.(\d+)(?:Z|[+-]\d{2}:?\d{2})$/i)?.[1] ?? "").padEnd(9, "0").slice(3, 9));
  return submillis(a) - submillis(b);
}

// This state belongs to the workspace, not the Overview panel: switching
// tabs must not discard a draft or release an in-flight save.
export function useCaseResolutionEditor(
  routeCaseId: string,
  caseId: string | undefined,
  resolution: string | undefined,
) {
  const { mutate } = useSWRConfig();
  const [states, setStates] = useState(new Map<string, EditorState>());
  const pending = useRef(new Set<string>());
  const visible = useRef<{ routeCaseId: string; caseId: string | undefined } | null>(null);
  useLayoutEffect(() => {
    visible.current = { routeCaseId, caseId };
    return () => { visible.current = null; };
  }, [routeCaseId, caseId]);

  const update = (id: string, apply: (state: EditorState) => EditorState) => {
    setStates((prev) => {
      const next = new Map(prev);
      next.set(id, apply(prev.get(id) ?? {}));
      return next;
    });
  };
  const state = caseId ? states.get(caseId) : undefined;

  const save = async () => {
    if (!caseId || !state?.draft || pending.current.has(caseId)) return;
    const submitted = state.draft;
    const isCurrent = () => visible.current?.routeCaseId === routeCaseId && visible.current?.caseId === caseId;
    pending.current.add(caseId);
    update(caseId, (current) => ({ ...current, saving: true }));
    try {
      const saved = await casesApi.update(caseId, { resolution: submitted.text });
      if (saved.id !== caseId || typeof saved.resolution !== "string") {
        throw new Error("the response did not confirm the resolution for this case");
      }
      const confirmed = saved.resolution;
      const visibleValue: { kind: "newer" | "different" | null } = { kind: null };
      // Merge only the confirmed field into the original case key.
      await mutate<Case>(
        ["case", routeCaseId],
        (current) => {
          if (current?.id !== caseId) return current;
          if (current.resolution !== confirmed) {
            const order = compareServerTimes(current.updatedAt, saved.updatedAt);
            // A later read may deliberately restore the value we saw before
            // saving, so a known later timestamp takes precedence regardless
            // of whether the cached text appears to have changed.
            if (order !== null && order > 0) {
              visibleValue.kind = "newer";
              return current;
            }
            if (current.resolution !== resolution && (order === null || order === 0)) {
              visibleValue.kind = "different";
              return current;
            }
          }
          return { ...current, resolution: confirmed };
        },
        { revalidate: false },
      );
      update(caseId, (current) => current.draft === submitted ? { ...current, draft: undefined } : current);
      if (isCurrent()) {
        toast.success(visibleValue.kind ? `Resolution saved; a ${visibleValue.kind} value is shown` : "Resolution saved");
      }
    } catch (err: unknown) {
      if (!isCurrent()) return;
      if (canUseDemoData()) {
        toast("Resolution kept as a draft (writes disabled in demo)");
      } else {
        const message = err instanceof Error ? err.message : "no confirmation was received";
        if (err instanceof ApiError && err.status >= 400 && err.status < 500 && err.status !== 408) {
          toast.error(`Resolution not saved — ${message}`);
        } else {
          toast.error(`Resolution save could not be confirmed — ${message}`);
        }
      }
    } finally {
      pending.current.delete(caseId);
      update(caseId, (current) => ({ ...current, saving: false }));
    }
  };

  return {
    text: state?.draft?.text ?? resolution ?? "",
    dirty: state?.draft !== undefined,
    saving: state?.saving ?? false,
    edit: (text: string) => {
      if (caseId) update(caseId, (current) => ({ ...current, draft: { text } }));
    },
    save,
  };
}

export function CaseResolutionEditor({
  text,
  dirty,
  saving,
  edit,
  save,
}: ReturnType<typeof useCaseResolutionEditor>) {
  return (
    <div className="space-y-2">
      <textarea
        value={text}
        onChange={(event) => edit(event.target.value)}
        rows={5}
        placeholder="Final summary, root cause, remediation…"
        className="w-full resize-none rounded-md border border-slate-700/70 bg-slate-900/40 px-2 py-1.5 text-xs text-slate-100 placeholder-slate-600 focus:border-emerald-500/40 focus:outline-none"
      />
      <div className="flex items-center justify-end">
        <button
          type="button"
          onClick={() => void save()}
          disabled={!dirty || saving}
          className="rounded-md bg-emerald-500 px-2.5 py-1.5 text-xs font-semibold text-emerald-950 transition-colors hover:bg-emerald-400 disabled:cursor-not-allowed disabled:bg-slate-800 disabled:text-slate-500"
        >
          {saving ? "Saving…" : "Save resolution"}
        </button>
      </div>
    </div>
  );
}
