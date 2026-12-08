/** LOCKON EWAC — Tactical Confirm Modal */
import { useEffect, useId, useRef, useState } from 'react';
import { motion, AnimatePresence } from 'framer-motion';

interface ConfirmModalProps {
  isOpen: boolean;
  title: string;
  message: string;
  confirmLabel?: string;
  cancelLabel?: string;
  variant?: 'danger' | 'warning' | 'info';
  /**
   * May be async. The modal closes when it settles, and stays open showing the
   * error when it throws: it used to close on the click whatever happened, so a
   * purge that failed looked exactly like one that worked.
   */
  onConfirm: () => void | Promise<void>;
  onCancel: () => void;
}

const errText = (err: unknown) =>
  err instanceof Error ? err.message : typeof err === 'string' ? err : 'unknown error';

export function ConfirmModal({
  isOpen,
  title,
  message,
  confirmLabel = 'CONFIRM',
  cancelLabel = 'CANCEL',
  variant = 'danger',
  onConfirm,
  onCancel,
}: ConfirmModalProps) {
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const titleId = useId();
  const messageId = useId();

  const cancelRef = useRef<HTMLButtonElement>(null);
  const returnFocusTo = useRef<HTMLElement | null>(null);
  const busyRef = useRef(busy);
  busyRef.current = busy;
  const onCancelRef = useRef(onCancel);
  onCancelRef.current = onCancel;

  /*
    Focus goes in on open, to CANCEL (the safe answer), and back to whatever
    opened the modal on close. It stayed on the button behind the modal, so
    Enter pressed PURGE again rather than anything in the dialog, and closing
    left focus on the page body.
  */
  useEffect(() => {
    if (isOpen) {
      returnFocusTo.current = document.activeElement instanceof HTMLElement ? document.activeElement : null;
      cancelRef.current?.focus();
      const onKey = (e: KeyboardEvent) => {
        if (e.key === 'Escape' && !busyRef.current) {
          e.stopPropagation();
          onCancelRef.current();
        }
      };
      document.addEventListener('keydown', onKey);
      return () => document.removeEventListener('keydown', onKey);
    }
    // A fresh opening starts clean.
    setError(null);
    setBusy(false);
    const back = returnFocusTo.current;
    returnFocusTo.current = null;
    if (back && back.isConnected) back.focus();
  }, [isOpen]);

  const confirm = async () => {
    if (busy) return;
    setBusy(true);
    setError(null);
    try {
      await onConfirm();
      onCancel();
    } catch (err) {
      console.error(`[ConfirmModal] ${title} failed:`, err);
      setError(errText(err));
    } finally {
      setBusy(false);
    }
  };

  const cancel = () => { if (!busy) onCancel(); };

  const variantStyles = {
    danger: {
      icon: '⚠',
      border: 'border-risk-critical/40',
      bg: 'bg-risk-critical/10',
      btnBg: 'bg-risk-critical hover:bg-risk-critical/80',
      text: 'text-risk-critical',
    },
    warning: {
      icon: '⚡',
      border: 'border-risk-high/40',
      bg: 'bg-risk-high/10',
      btnBg: 'bg-risk-high hover:bg-risk-high/80',
      text: 'text-risk-high',
    },
    info: {
      icon: 'ℹ',
      border: 'border-neon-500/40',
      bg: 'bg-neon-500/10',
      btnBg: 'bg-neon-600 hover:bg-neon-500',
      text: 'text-neon-400',
    },
  };

  const s = variantStyles[variant];

  return (
    <AnimatePresence>
      {isOpen && (
        <>
          {/* Backdrop */}
          <motion.div
            initial={{ opacity: 0 }}
            animate={{ opacity: 1 }}
            exit={{ opacity: 0 }}
            onClick={cancel}
            className="fixed inset-0 z-[300] bg-space-950/70 backdrop-blur-sm"
          />

          {/* Modal */}
          <motion.div
            role="dialog"
            aria-modal="true"
            aria-labelledby={titleId}
            aria-describedby={messageId}
            initial={{ opacity: 0, scale: 0.9, y: 20 }}
            animate={{ opacity: 1, scale: 1, y: 0 }}
            exit={{ opacity: 0, scale: 0.9, y: 20 }}
            transition={{ type: 'spring', damping: 25, stiffness: 300 }}
            className="fixed top-1/2 left-1/2 -translate-x-1/2 -translate-y-1/2 z-[301] w-full max-w-md"
          >
            <div className={`bg-space-900 border ${s.border} rounded-xl shadow-2xl overflow-hidden`}>
              {/* Header */}
              <div className={`px-6 pt-6 pb-4 ${s.bg} border-b border-space-500/20`}>
                <div className="flex items-center gap-3">
                  <span className={`text-2xl ${s.text}`} aria-hidden="true">{s.icon}</span>
                  <h3 id={titleId} className="text-lg font-bold text-white font-tactical tracking-wider">{title}</h3>
                </div>
              </div>

              {/* Body */}
              <div className="px-6 py-5">
                {/* pre-line so a multi-paragraph message keeps its breaks;
                    without it every newline collapsed into one wall of text. */}
                <p id={messageId} className="text-sm text-gray-300 font-mono leading-relaxed whitespace-pre-line">{message}</p>
                {error && (
                  <p role="alert" className="mt-3 text-xs font-mono text-risk-critical border border-risk-critical/40 bg-risk-critical/10 rounded px-3 py-2">
                    FAILED: {error}
                  </p>
                )}
              </div>

              {/* Actions */}
              <div className="px-6 pb-5 flex items-center justify-end gap-3">
                <button
                  ref={cancelRef}
                  type="button"
                  onClick={cancel}
                  disabled={busy}
                  className="px-5 py-2.5 text-xs font-tactical tracking-widest uppercase text-gray-400 hover:text-white bg-space-800 hover:bg-space-700 border border-space-500/30 rounded-lg transition-colors disabled:opacity-50 focus:outline-none focus-visible:ring-2 focus-visible:ring-neon-400"
                >
                  {cancelLabel}
                </button>
                <button
                  type="button"
                  onClick={confirm}
                  disabled={busy}
                  className={`px-5 py-2.5 text-xs font-tactical tracking-widest uppercase text-white ${s.btnBg} rounded-lg transition-colors shadow-lg disabled:opacity-60 focus:outline-none focus-visible:ring-2 focus-visible:ring-white`}
                >
                  {confirmLabel}
                </button>
              </div>
            </div>
          </motion.div>
        </>
      )}
    </AnimatePresence>
  );
}
