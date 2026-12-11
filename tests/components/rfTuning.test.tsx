/**
 * The RF tuning card says what its settings do, and leads with the method to use.
 *
 *     npm run test:components
 *
 * Why this exists.
 *
 * The card offered three location methods side by side, and one real survey was
 * run on the weakest of them -- a "sanity baseline, not a transmitter fix" by
 * the card's own words -- with no radius and no mirrored candidate on any access
 * point. The other two are kept for machines too slow for the grid, folded away
 * under that reason. The scan interval was labelled "aggressive / stealthy",
 * which said neither what it costs nor what it buys, and the archive note
 * claimed a GPR surface was fitted on every archive when it is a button, and
 * one whose result used to overwrite the position estimate.
 */
import { describe, expect, test, vi } from 'vitest';
import { render, screen, fireEvent } from '@testing-library/react';

import { RfTuningCard, RECOMMENDED_INTERVAL_S } from '../../src/components/settings/RfTuningCard';
import { engineIPC } from '../../src/lib/ipc';
import { useEngineStore, migrateEngineConfig } from '../../src/stores/engineStore';

function setMethod(locationMethod: 'bayesian_grid' | 'weighted_centroid' | 'trilateration') {
  useEngineStore.setState(s => ({ config: { ...s.config, locationMethod } }));
}

describe('location method', () => {
  test('the grid leads, and the cheaper methods are folded away under why they exist', () => {
    setMethod('bayesian_grid');
    const { container } = render(<RfTuningCard updateConfig={vi.fn()} />);
    expect(screen.getByTestId('method-bayesian_grid').getAttribute('aria-pressed')).toBe('true');
    const details = container.querySelector('details')!;
    expect(details.open).toBe(false);
    expect(details.textContent).toContain('LOW-SPEC MACHINE');
    expect(details.contains(screen.getByTestId('method-weighted_centroid'))).toBe(true);
    expect(details.contains(screen.getByTestId('method-trilateration'))).toBe(true);
  });

  test('a cheaper method in use is not hidden', () => {
    setMethod('weighted_centroid');
    const { container } = render(<RfTuningCard updateConfig={vi.fn()} />);
    expect(container.querySelector('details')!.open).toBe(true);
    expect(screen.getByTestId('method-weighted_centroid').getAttribute('aria-pressed')).toBe('true');
  });

  test('choosing a method saves it', () => {
    setMethod('bayesian_grid');
    const update = vi.fn();
    render(<RfTuningCard updateConfig={update} />);
    fireEvent.click(screen.getByTestId('method-trilateration'));
    expect(update).toHaveBeenCalledWith({ locationMethod: 'trilateration' });
  });
});

describe('what the card claims', () => {
  test('the scan interval says what it trades', () => {
    setMethod('bayesian_grid');
    render(<RfTuningCard updateConfig={vi.fn()} />);
    expect(screen.queryByText(/Aggressive|Stealthy/)).toBeNull();
    expect(screen.getByText(/more readings, more probe requests/)).toBeTruthy();
  });

  test('the archive note says what reopening a mission does, and offers no GPR', () => {
    setMethod('bayesian_grid');
    const { container } = render(<RfTuningCard updateConfig={vi.fn()} />);
    const text = container.textContent ?? '';
    expect(text).toContain('re-runs this method over every stored sighting');
    expect(text).not.toMatch(/GPR/);
  });

  test('the current route is read out on the map, not duplicated here', () => {
    setMethod('bayesian_grid');
    render(<RfTuningCard updateConfig={vi.fn()} />);
    expect(screen.queryByText(/CURRENT ROUTE/)).toBeNull();
  });
});

describe('scan interval', () => {
  function setInterval(scanInterval: number, scanning: boolean) {
    useEngineStore.setState(s => ({ scanning, config: { ...s.config, scanInterval, locationMethod: 'bayesian_grid' } }));
  }

  test('a change reaches a running scan, not only the next one', () => {
    setInterval(3, true);
    const send = vi.spyOn(engineIPC, 'send').mockResolvedValue(undefined as never);
    const update = vi.fn();
    render(<RfTuningCard updateConfig={update} />);
    fireEvent.change(screen.getByLabelText('Scan interval in seconds'), { target: { value: '2' } });
    expect(update).toHaveBeenCalledWith({ scanInterval: 2 });
    expect(send).toHaveBeenCalledWith('set_scan_interval', { scan_interval: 2 });
    send.mockRestore();
  });

  test('with no scan running it is only saved', () => {
    setInterval(3, false);
    const send = vi.spyOn(engineIPC, 'send').mockResolvedValue(undefined as never);
    render(<RfTuningCard updateConfig={vi.fn()} />);
    fireEvent.change(screen.getByLabelText('Scan interval in seconds'), { target: { value: '2' } });
    expect(send).not.toHaveBeenCalled();
    send.mockRestore();
  });

  test('the recommended range is marked, explained, and a value outside it says so', () => {
    expect(RECOMMENDED_INTERVAL_S).toEqual([2, 3]);
    setInterval(1, false);
    const { unmount } = render(<RfTuningCard updateConfig={vi.fn()} />);
    expect(screen.getByTestId('scan-interval-recommended')).toBeTruthy();
    expect(screen.getByTestId('scan-interval-why').textContent).toContain('probe requests');
    expect(screen.getByTestId('scan-interval-value').textContent).toContain('outside recommended');
    unmount();
    setInterval(2.5, false);
    render(<RfTuningCard updateConfig={vi.fn()} />);
    expect(screen.getByTestId('scan-interval-value').textContent).toBe('2.5s');
  });
});

describe('saved settings from before', () => {
  test('the old default moves to the grid once', () => {
    const out = migrateEngineConfig({ config: { locationMethod: 'weighted_centroid', scanInterval: 2 } }, 0);
    expect(out.config).toEqual({ locationMethod: 'bayesian_grid', scanInterval: 2 });
  });

  test('a choice made after that, or trilateration, is kept', () => {
    expect(migrateEngineConfig({ config: { locationMethod: 'weighted_centroid' } }, 1).config?.locationMethod)
      .toBe('weighted_centroid');
    expect(migrateEngineConfig({ config: { locationMethod: 'trilateration' } }, 0).config?.locationMethod)
      .toBe('trilateration');
    expect(migrateEngineConfig(undefined, 0)).toEqual({});
  });
});
