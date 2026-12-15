/**
 * A modal panel with the behaviour ConfirmModal established: announced as a
 * dialog, focus moved in on open to the element given as the safe answer,
 * Escape closes it, and focus goes back to whatever opened it.
 *
 * Rendered into document.body: a parent with a backdrop filter (the top bar has
 * one) becomes the containing block of anything fixed inside it, and the panel
 * would be laid out inside a 48-pixel bar. Into the fullscreen element instead
 * when there is one: a fullscreen survey map shows nothing outside itself, so
 * CRITERIA opened from it was drawn behind the map where nobody could see it.
 */
import { useEffect, useId, useRef, type ReactNode, type RefObject } from 'react';
import { createPortal } from 'react-dom';
import { motion, AnimatePresence } from 'framer-motion';

export function Dialog({
  open, title, onClose, initialFocus, children, footer, tone = 'neon', closable = true, testId, wide = false,
}: {
  open: boolean;
  title: ReactNode;
  onClose: () => void;
  /** Focused on open: the safe answer. */
  initialFocus?: RefObject<HTMLElement | null>;
  children: ReactNode;
  footer?: ReactNode;
  tone?: 'neon' | 'critical' | 'success';
  /** False while something is in flight: Escape and the backdrop do nothing. */
  closable?: boolean;
  testId?: string;
  /** A reference panel rather than a question: wider, the same behaviour. */
  wide?: boolean;
}) {
  const titleId = useId();
  const returnFocusTo = useRef<HTMLElement | null>(null);
  const closableRef = useRef(closable);
  closableRef.current = closable;
  const onCloseRef = useRef(onClose);
  onCloseRef.current = onClose;

  useEffect(() => {
    if (!open) {
      const back = returnFocusTo.current;
      returnFocusTo.current = null;
      if (back && back.isConnected) back.focus();
      return;
    }
    returnFocusTo.current = document.activeElement instanceof HTMLElement ? document.activeElement : null;
    initialFocus?.current?.focus();
    const onKey = (e: KeyboardEvent) => {
      if (e.key === 'Escape' && closableRef.current) {
        e.stopPropagation();
        onCloseRef.current();
      }
    };
    document.addEventListener('keydown', onKey);
    return () => document.removeEventListener('keydown', onKey);
    // initialFocus is a ref: reading it on open is the point.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [open]);

  const border = tone === 'critical' ? 'border-risk-critical/40'
    : tone === 'success' ? 'border-signal-strong/40' : 'border-neon-500/40';
  const head = tone === 'critical' ? 'bg-risk-critical/10'
    : tone === 'success' ? 'bg-signal-strong/10' : 'bg-neon-500/10';

  const host = (typeof document !== 'undefined' && document.fullscreenElement) || document.body;
  return createPortal(
    <AnimatePresence>
      {open && (
        <>
          <motion.div
            initial={{ opacity: 0 }} animate={{ opacity: 1 }} exit={{ opacity: 0 }}
            onClick={() => { if (closable) onClose(); }}
            className="fixed inset-0 z-[300] bg-space-950/70 backdrop-blur-sm"
          />
          <motion.div
            role="dialog"
            aria-modal="true"
            aria-labelledby={titleId}
            data-testid={testId}
            initial={{ opacity: 0, scale: 0.95, y: 16 }}
            animate={{ opacity: 1, scale: 1, y: 0 }}
            exit={{ opacity: 0, scale: 0.95, y: 16 }}
            transition={{ type: 'spring', damping: 25, stiffness: 300 }}
            className={`fixed top-1/2 left-1/2 -translate-x-1/2 -translate-y-1/2 z-[301] ${wide ? 'w-[min(56rem,calc(100vw-2rem))]' : 'w-[min(36rem,calc(100vw-2rem))]'} max-h-[calc(100vh-2rem)] flex`}
          >
            <div className={`bg-space-900 border ${border} rounded-xl shadow-2xl overflow-hidden flex flex-col w-full`}>
              <div className={`shrink-0 px-6 py-4 ${head} border-b border-space-500/20`}>
                <h3 id={titleId} className="text-base font-bold text-white font-tactical tracking-wider">{title}</h3>
              </div>
              <div className="px-6 py-5 overflow-y-auto min-h-0">{children}</div>
              {footer && <div className="shrink-0 px-6 pb-5 pt-1 flex flex-wrap items-center justify-end gap-3">{footer}</div>}
            </div>
          </motion.div>
        </>
      )}
    </AnimatePresence>,
    host,
  );
}

/** The button styles the two end-of-work panels share. */
export const dialogButton = {
  quiet: 'px-4 py-2.5 text-xs font-tactical tracking-widest uppercase text-gray-400 hover:text-white bg-space-800 hover:bg-space-700 border border-space-500/30 rounded-lg transition-colors disabled:opacity-50 focus:outline-none focus-visible:ring-2 focus-visible:ring-neon-400',
  primary: 'px-4 py-2.5 text-xs font-tactical tracking-widest uppercase text-white bg-neon-600 hover:bg-neon-500 rounded-lg transition-colors shadow-lg disabled:opacity-60 focus:outline-none focus-visible:ring-2 focus-visible:ring-white',
  danger: 'px-4 py-2.5 text-xs font-tactical tracking-widest uppercase text-risk-critical bg-risk-critical/10 hover:bg-risk-critical/20 border border-risk-critical/40 rounded-lg transition-colors disabled:opacity-50 focus:outline-none focus-visible:ring-2 focus-visible:ring-risk-critical',
};
