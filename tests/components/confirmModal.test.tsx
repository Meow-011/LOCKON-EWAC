/**
 * The confirmation in front of every destructive action.
 *
 *     npm run test:components
 *
 * Why this exists.
 *
 * It was a pair of positioned divs: nothing announced it as a dialog, focus
 * stayed on the button behind it (so Enter pressed the PURGE button again, not
 * CANCEL), Escape did nothing, and closing it left focus on the page body. The
 * failure path, an `onConfirm` that throws, is covered with Scan History in
 * `lanAudit.test.tsx`, which is where it was found.
 */
import { describe, expect, test, vi } from 'vitest';
import { useState } from 'react';
import { render, screen, fireEvent } from '@testing-library/react';
import userEvent from '@testing-library/user-event';

import { ConfirmModal } from '../../src/components/common/ConfirmModal';

function Harness({ onConfirm = () => {} }: { onConfirm?: () => void | Promise<void> }) {
  const [open, setOpen] = useState(false);
  return (
    <>
      <button onClick={() => setOpen(true)}>PURGE</button>
      <ConfirmModal
        isOpen={open}
        title="PURGE EVERYTHING"
        message="All of it."
        confirmLabel="PURGE ALL"
        onConfirm={onConfirm}
        onCancel={() => setOpen(false)}
      />
    </>
  );
}

describe('the confirm modal', () => {
  test('is a labelled modal dialog', async () => {
    render(<Harness />);
    await userEvent.click(screen.getByRole('button', { name: 'PURGE' }));
    const dialog = screen.getByRole('dialog', { name: 'PURGE EVERYTHING' });
    expect(dialog.getAttribute('aria-modal')).toBe('true');
    expect(dialog.getAttribute('aria-describedby')).toBeTruthy();
  });

  test('takes focus when it opens, on CANCEL, and gives it back when it closes', async () => {
    render(<Harness />);
    const opener = screen.getByRole('button', { name: 'PURGE' });
    await userEvent.click(opener);
    expect(document.activeElement).toBe(screen.getByRole('button', { name: 'CANCEL' }));
    await userEvent.click(screen.getByRole('button', { name: 'CANCEL' }));
    // It animates out.
    await vi.waitFor(() => expect(screen.queryByRole('dialog')).toBeNull());
    expect(document.activeElement).toBe(opener);
  });

  test('Escape cancels and does not confirm', async () => {
    const onConfirm = vi.fn();
    render(<Harness onConfirm={onConfirm} />);
    const opener = screen.getByRole('button', { name: 'PURGE' });
    await userEvent.click(opener);
    fireEvent.keyDown(document, { key: 'Escape' });
    await vi.waitFor(() => expect(screen.queryByRole('dialog')).toBeNull());
    expect(onConfirm).not.toHaveBeenCalled();
    expect(document.activeElement).toBe(opener);
  });
});
