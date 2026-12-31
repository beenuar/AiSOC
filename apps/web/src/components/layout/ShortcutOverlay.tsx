'use client';

/**
 * Keyboard shortcut overlay (UI program Phase 1 — keyboard-first pass).
 *
 * `?` from anywhere in the console (except while typing) opens a glass
 * panel listing the keyboard surface the console actually implements —
 * every row here corresponds to a real handler, and adding a shortcut to
 * this list without wiring it is the lie the list exists to prevent.
 *
 * Also opens via the `aisoc:show-shortcuts` window event, which the
 * command palette dispatches, so the two discovery paths (palette search
 * and `?`) converge on the same truth.
 */

import { useCallback, useEffect, useRef, useState } from 'react';
import { AnimatePresence, motion } from 'framer-motion';
import { SPRING, tabFade, useConsoleVariants } from '@/lib/motion';

export const SHOW_SHORTCUTS_EVENT = 'aisoc:show-shortcuts';

interface ShortcutRow {
  keys: string[];
  action: string;
}

interface ShortcutGroup {
  heading: string;
  rows: ShortcutRow[];
}

const SHORTCUT_GROUPS: ShortcutGroup[] = [
  {
    heading: 'Global',
    rows: [
      { keys: ['⌘', 'K'], action: 'Open the command palette' },
      { keys: ['⌘', 'J'], action: 'Ask the Copilot (floating dock)' },
      { keys: ['?'], action: 'Show this overlay' },
      { keys: ['Esc'], action: 'Close the open panel' },
    ],
  },
  {
    heading: 'Alert queue',
    rows: [
      { keys: ['J', '/', 'K'], action: 'Move the selection down / up (the rail follows)' },
      { keys: ['↓', '/', '↑'], action: 'Same as J / K' },
      { keys: ['Enter'], action: "Open the selected alert's full detail" },
      { keys: ['A'], action: 'Assign the selected alert to me' },
      { keys: ['E'], action: 'Escalate the selected alert one severity level' },
      { keys: ['C'], action: 'Resolve the selected alert and move to the next' },
      { keys: ['Esc'], action: 'Clear the selection and close the rail' },
    ],
  },
  {
    heading: 'Data tables',
    rows: [
      { keys: ['J', '/', 'K'], action: 'Move the active row' },
      { keys: ['Home', '/', 'End'], action: 'Jump to the first / last row' },
      { keys: ['Enter'], action: 'Open the active row' },
    ],
  },
];

function isTypingTarget(target: EventTarget | null): boolean {
  if (!(target instanceof Element)) return false;
  if (target.closest('input, textarea, select, [contenteditable="true"], .monaco-editor')) {
    return true;
  }
  return false;
}

export function ShortcutOverlay() {
  const [open, setOpen] = useState(false);
  const closeButtonRef = useRef<HTMLButtonElement | null>(null);
  const variants = useConsoleVariants(tabFade);

  useEffect(() => {
    function onKey(event: KeyboardEvent) {
      if (event.key === '?' && !isTypingTarget(event.target)) {
        event.preventDefault();
        setOpen((previous) => !previous);
        return;
      }
      if (event.key === 'Escape') setOpen(false);
    }
    function onShow() {
      setOpen(true);
    }
    window.addEventListener('keydown', onKey);
    window.addEventListener(SHOW_SHORTCUTS_EVENT, onShow);
    return () => {
      window.removeEventListener('keydown', onKey);
      window.removeEventListener(SHOW_SHORTCUTS_EVENT, onShow);
    };
  }, []);

  // Focus lands on the close control when the dialog opens, so Escape and
  // Enter are immediately meaningful to a keyboard user.
  useEffect(() => {
    if (open) closeButtonRef.current?.focus();
  }, [open]);

  const close = useCallback(() => setOpen(false), []);

  return (
    <AnimatePresence>
      {open && (
        <motion.div
          key="shortcut-overlay"
          initial={{ opacity: 0 }}
          animate={{ opacity: 1 }}
          exit={{ opacity: 0 }}
          transition={{ duration: 0.12 }}
          className="fixed inset-0 z-[70] flex items-start justify-center px-4 pt-[14vh]"
          role="dialog"
          aria-modal="true"
          aria-label="Keyboard shortcuts"
        >
          <button
            type="button"
            aria-label="Close keyboard shortcuts"
            className="absolute inset-0 bg-black/70 backdrop-blur-sm"
            onClick={close}
          />
          <motion.div
            variants={variants}
            initial="hidden"
            animate="visible"
            exit="exit"
            transition={SPRING.dialog}
            className="surface-glass relative w-full max-w-lg overflow-hidden rounded-xl border shadow-2xl shadow-black/50"
          >
            <div className="flex items-center justify-between border-b border-gray-800/60 px-5 py-3">
              <h2 className="text-sm font-semibold text-gray-100">Keyboard shortcuts</h2>
              <button
                ref={closeButtonRef}
                type="button"
                onClick={close}
                className="rounded px-2 py-0.5 text-xs text-gray-500 transition-colors hover:bg-gray-800/60 hover:text-gray-300"
              >
                Close
              </button>
            </div>
            <div className="max-h-[60vh] space-y-5 overflow-y-auto px-5 py-4">
              {SHORTCUT_GROUPS.map((group) => (
                <section key={group.heading}>
                  <h3 className="mb-2 text-[11px] font-semibold uppercase tracking-wider text-gray-500">
                    {group.heading}
                  </h3>
                  <ul className="space-y-1.5">
                    {group.rows.map((row) => (
                      <li
                        key={`${group.heading}:${row.action}`}
                        className="flex items-center justify-between gap-4 text-sm text-gray-300"
                      >
                        <span>{row.action}</span>
                        <span className="flex shrink-0 items-center gap-0.5">
                          {row.keys.map((key, keyIndex) =>
                            key === '/' ? (
                              <span key={keyIndex} className="px-0.5 text-[10px] text-gray-600">
                                /
                              </span>
                            ) : (
                              <kbd
                                key={keyIndex}
                                className="rounded border border-gray-700 bg-gray-900/70 px-1.5 py-0.5 font-mono text-[10px] text-gray-400"
                              >
                                {key}
                              </kbd>
                            ),
                          )}
                        </span>
                      </li>
                    ))}
                  </ul>
                </section>
              ))}
            </div>
            <p className="border-t border-gray-800/60 px-5 py-2 text-[11px] text-gray-600">
              Every shortcut listed is wired — the alert-queue keys work when the queue has focus.
            </p>
          </motion.div>
        </motion.div>
      )}
    </AnimatePresence>
  );
}
