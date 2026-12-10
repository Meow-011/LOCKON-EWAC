/**
 * Esc closes a side drawer, as it closes every Dialog and ConfirmModal.
 *
 * The LAN audit's host and history drawers could be closed only with the mouse.
 * A dialog opened over a drawer (DELETE SESSION, PURGE) handles Esc itself on
 * the same document listener list, where `stopPropagation` does not reach this
 * one -- so a drawer stands aside while any dialog is open, and one Esc closes
 * one layer.
 */
import { useEffect, useRef } from 'react';

export function useEscapeToClose(open: boolean, onClose: () => void) {
  const onCloseRef = useRef(onClose);
  onCloseRef.current = onClose;
  useEffect(() => {
    if (!open) return;
    const onKey = (e: KeyboardEvent) => {
      if (e.key !== 'Escape') return;
      if (document.querySelector('[role="dialog"]')) return;
      onCloseRef.current();
    };
    document.addEventListener('keydown', onKey);
    return () => document.removeEventListener('keydown', onKey);
  }, [open]);
}
