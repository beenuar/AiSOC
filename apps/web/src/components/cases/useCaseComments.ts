import { useCallback, useEffect, useRef, useState } from "react";
import toast from "react-hot-toast";
import { casesApi, type CaseTimelineEvent } from "@/lib/api";
import { canUseDemoData } from "@/lib/demoFallback";

type LocalComment = { caseId: string; event: CaseTimelineEvent };
type FailedDraft = { caseId: string; id: string; text: string; checked: boolean };
type TimelineSnapshot = { sequence: number; events: CaseTimelineEvent[] };

const COMMENT_ID = /^[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}$/i;

export function useCaseComments(caseId: string, recordId: string | undefined) {
  const [drafts, setDrafts] = useState(() => new Map<string, string>());
  const [localComments, setLocalComments] = useState<LocalComment[]>([]);
  const [failedDrafts, setFailedDrafts] = useState<FailedDraft[]>([]);
  const [timelines, setTimelines] = useState(() => new Map<string, TimelineSnapshot>());
  const readSequence = useRef(0);
  const checking = useRef(new Set<string>());
  const [checkingCases, setCheckingCases] = useState(() => new Set<string>());
  const sequence = useRef(0);
  const draft = drafts.get(caseId) ?? "";

  const readTimeline = useCallback(async (id: string) => {
    const sequence = ++readSequence.current;
    const result = await casesApi.getTimeline(id);
    if (!Array.isArray(result?.events)) throw new Error("Invalid timeline response");

    // Initial/revisit loads and manual checks share the same per-case snapshot.
    // A late older read cannot overwrite a newer result.
    setTimelines((current) => {
      if ((current.get(id)?.sequence ?? 0) > sequence) return current;
      return new Map(current).set(id, { sequence, events: result.events });
    });
  }, []);

  useEffect(() => {
    void readTimeline(caseId).catch(() => {
      // Preserve the last read if available; otherwise use the inline timeline.
    });
  }, [caseId, readTimeline]);

  const setDraft = (text: string) => {
    setDrafts((current) => new Map(current).set(caseId, text));
  };

  const post = async () => {
    const body = draft.trim();
    if (!recordId || !body) return;
    const id = `pending-comment-${++sequence.current}`;
    const optimistic: CaseTimelineEvent = {
      id,
      type: "comment",
      timestamp: new Date().toISOString(),
      title: "Posting comment…",
      description: body,
      actor: "you",
    };
    // Comment acknowledgements change this timeline overlay only. They must
    // not restore a stale case snapshot over other notes, case status, or tasks.
    const revise = (event?: CaseTimelineEvent) => {
      setLocalComments((current) =>
        current.flatMap((item) =>
          item.event.id !== id ? [item] : event ? [{ caseId, event }] : [],
        ),
      );
    };
    setLocalComments((current) => [...current, { caseId, event: optimistic }]);
    setDraft("");

    let receivedResponse = false;
    try {
      const saved = await casesApi.addComment(recordId, body);
      receivedResponse = true;
      if (
        !saved ||
        typeof saved.id !== "string" ||
        !COMMENT_ID.test(saved.id) ||
        saved.case_id !== recordId ||
        saved.body !== body ||
        (saved.author !== null && typeof saved.author !== "string") ||
        typeof saved.is_system !== "boolean" ||
        typeof saved.created_at !== "string" ||
        !Number.isFinite(Date.parse(saved.created_at))
      ) {
        throw new Error("The case service returned an invalid comment acknowledgement.");
      }
      revise({
        id: `comment-${saved.id}`,
        type: "comment",
        timestamp: saved.created_at,
        title: saved.is_system ? "System note" : "Comment",
        description: saved.body,
        actor: saved.author ?? undefined,
      });
      toast.success("Comment added");
    } catch (error) {
      if (!receivedResponse && canUseDemoData()) {
        revise({ ...optimistic, title: "Local demo comment" });
        toast("Saved locally (writes disabled in demo)");
        return;
      }

      revise();
      // The request may have committed even if its response never arrived.
      // Keep the submitted text separate from whatever the analyst is typing.
      setFailedDrafts((current) => [...current, { caseId, id, text: draft, checked: false }]);
      const message = error instanceof Error ? error.message : "the case service rejected the write";
      toast.error(`Could not confirm comment — ${message}`);
    }
  };

  const checkTimeline = async (failed: FailedDraft) => {
    if (!recordId || failed.caseId !== caseId || checking.current.has(caseId)) return;
    checking.current.add(caseId);
    setCheckingCases(new Set(checking.current));
    setFailedDrafts((current) =>
      current.map((item) => item.id === failed.id ? { ...item, checked: false } : item),
    );
    try {
      await readTimeline(caseId);
      setFailedDrafts((current) =>
        current.map((item) => item.id === failed.id ? { ...item, checked: true } : item),
      );
    } catch {
      toast.error("Could not refresh the timeline. Check it again before reposting.");
    } finally {
      checking.current.delete(caseId);
      setCheckingCases(new Set(checking.current));
    }
  };

  const restore = (failed: FailedDraft) => {
    if (failed.caseId !== caseId || !failed.checked || draft !== "") return;
    setDraft(failed.text);
    setFailedDrafts((current) => current.filter((item) => item.id !== failed.id));
  };

  return {
    draft,
    setDraft,
    post,
    restore,
    checkTimeline,
    checkingTimeline: checkingCases.has(caseId),
    timeline: timelines.get(caseId)?.events ?? [],
    events: localComments.filter((item) => item.caseId === caseId).map((item) => item.event),
    failedDrafts: failedDrafts.filter((item) => item.caseId === caseId),
  };
}
