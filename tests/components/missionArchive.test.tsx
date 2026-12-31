/**
 * The Mission Archive drawer: the list of recorded missions, and replay.
 *
 *     npm run test:components
 *
 * Why this exists.
 *
 * Three things here were wrong and nothing covered the drawer:
 *
 * - Replay asked for the mission's positions without saying how to locate an
 *   access point, so `getMissionData` fell back to its own default and the map
 *   of a replay disagreed with the live map and the report whenever the
 *   operator had chosen another method in Settings.
 * - The start time went through `new Date()`, which reads SQLite's zone-less
 *   UTC stamp as local time: in Bangkok a mission started at 17:00 was listed
 *   at 10:00.
 * - Replay and delete were offered for the mission still running. Replaying
 *   anything dropped the running mission from the store while the engine kept
 *   scanning into it, and deleting it removed the rows being written to.
 *
 * The SQL behind `getMissions` and `getMissionData` is covered against real
 * SQLite by `tests/database.test.mjs`; here the module is replaced so the test
 * can see what the drawer asks of it.
 */
import { afterEach, beforeEach, describe, expect, test, vi } from 'vitest';
import { render, screen, fireEvent, waitFor } from '@testing-library/react';

const getMissionData = vi.fn(async (_id: string, _method?: string) => ({ aps: [], gpsPath: [] }));
const deleteMission = vi.fn(async (_id: string) => {});
let missionRows: any[] = [];
/** The error `getMissions` fails with, when set. */
let listFails: string | null = null;

vi.mock('../../src/lib/wardrivingDB', async (importOriginal) => ({
  ...(await importOriginal<typeof import('../../src/lib/wardrivingDB')>()),
  getMissions: async () => { if (listFails) throw new Error(listFails); return missionRows; },
  getMissionData: (id: string, method?: string) => getMissionData(id, method),
  deleteMission: (id: string) => deleteMission(id),
}));

import { MissionArchiveDrawer } from '../../src/components/dashboard/MissionArchiveDrawer';
import { useUIStore } from '../../src/stores/uiStore';
import { useMissionStore } from '../../src/stores/missionStore';
import { useEngineStore } from '../../src/stores/engineStore';

const FIELD = { id: 'M-FIELD', name: 'NORTH SWEEP', start_time: '2026-12-08 10:00:00', status: 'COMPLETED', total_aps: 4, high_risk_aps: 1, is_simulated: 0 };
const RUNNING = { id: 'M-RUN', name: 'SOUTH SWEEP', start_time: '2026-12-09 02:30:00', status: 'ACTIVE', total_aps: 2, high_risk_aps: 0, is_simulated: 0 };

function open() {
  useUIStore.setState({ showMissionArchive: true } as any);
  return render(<MissionArchiveDrawer />);
}

const savedTz = process.env.TZ;

beforeEach(() => {
  getMissionData.mockClear();
  deleteMission.mockClear();
  missionRows = [FIELD, RUNNING];
  listFails = null;
  useMissionStore.getState().reset();
});

afterEach(() => {
  process.env.TZ = savedTz;
  useUIStore.setState({ showMissionArchive: false } as any);
  useMissionStore.getState().reset();
});

describe('replay', () => {
  test('locates access points the way Settings says, not getMissionData\'s default', async () => {
    useEngineStore.setState({ config: { ...useEngineStore.getState().config, locationMethod: 'weighted_centroid' } } as any);
    missionRows = [FIELD];
    open();
    fireEvent.click(await screen.findByRole('button', { name: /REPLAY MISSION/i }));
    await waitFor(() => expect(getMissionData).toHaveBeenCalled());
    expect(getMissionData).toHaveBeenCalledWith('M-FIELD', 'weighted_centroid');
    expect(useMissionStore.getState().viewingMissionId).toBe('M-FIELD');
  });
});

describe('deleting', () => {
  const del = async (name: string) => {
    fireEvent.click(await screen.findByRole('button', { name: `Delete mission ${name}` }));
    fireEvent.click(screen.getByRole('button', { name: `Confirm delete mission ${name}` }));
  };

  test('the survey on replay ends the replay: EXIT PLAYBACK went with its row', async () => {
    missionRows = [FIELD];
    useMissionStore.getState().loadArchive('M-FIELD', [{ bssid: '00:00:5E:00:53:01', ssid: 'KESTREL' } as any], [[1, 1], [2, 2]]);
    expect(useMissionStore.getState().viewingMissionId).toBe('M-FIELD');
    open();
    deleteMission.mockImplementationOnce(async () => { missionRows = []; });
    await del('NORTH SWEEP');
    await waitFor(() => expect(useMissionStore.getState().viewingMissionId).toBeNull());
    expect(useMissionStore.getState().accessPoints.size).toBe(0);
    expect(useMissionStore.getState().pathCoords).toEqual([]);
  });

  test('another survey leaves the replay alone', async () => {
    missionRows = [FIELD, { ...RUNNING, status: 'COMPLETED' }];
    useMissionStore.getState().loadArchive('M-FIELD', [], []);
    open();
    await del('SOUTH SWEEP');
    await waitFor(() => expect(deleteMission).toHaveBeenCalledWith('M-RUN'));
    await waitFor(() => expect(screen.queryByText('SOUTH SWEEP')).toBeTruthy());
    expect(useMissionStore.getState().viewingMissionId).toBe('M-FIELD');
  });

  test('one that fails says so, and keeps the survey and its replay', async () => {
    const said: string[] = [];
    const onToast = (e: Event) => said.push((e as CustomEvent).detail.message);
    window.addEventListener('lockon:toast', onToast);
    try {
      missionRows = [FIELD];
      useMissionStore.getState().loadArchive('M-FIELD', [], []);
      open();
      deleteMission.mockRejectedValueOnce(new Error('database is locked'));
      await del('NORTH SWEEP');
      await waitFor(() => expect(said).toEqual(['The survey was not deleted: database is locked']));
      expect(screen.getByText('NORTH SWEEP')).toBeTruthy();
      expect(useMissionStore.getState().viewingMissionId).toBe('M-FIELD');
    } finally { window.removeEventListener('lockon:toast', onToast); }
  });
});

describe('a read that fails', () => {
  test('is not an empty archive, and can be tried again', async () => {
    listFails = 'database is locked';
    missionRows = [FIELD];
    open();
    expect((await screen.findByRole('alert')).textContent).toMatch(/Could not read the surveys: database is locked/);
    expect(screen.queryByText(/Archive Empty/i)).toBeNull();
    listFails = null;
    fireEvent.click(screen.getByRole('button', { name: 'TRY AGAIN' }));
    expect(await screen.findByText('NORTH SWEEP')).toBeTruthy();
    expect(screen.queryByRole('alert')).toBeNull();
  });

  test('a replay that cannot be read says so', async () => {
    const said: string[] = [];
    const onToast = (e: Event) => said.push((e as CustomEvent).detail.message);
    window.addEventListener('lockon:toast', onToast);
    try {
      missionRows = [FIELD];
      getMissionData.mockRejectedValueOnce(new Error('disk I/O error'));
      open();
      fireEvent.click(await screen.findByRole('button', { name: /REPLAY MISSION/i }));
      await waitFor(() => expect(said).toEqual(['The survey could not be replayed: disk I/O error']));
      expect(useMissionStore.getState().viewingMissionId).toBeNull();
    } finally { window.removeEventListener('lockon:toast', onToast); }
  });
});

describe('the start time', () => {
  test('is the stored UTC instant shown in local time', async () => {
    process.env.TZ = 'Asia/Bangkok';
    missionRows = [FIELD];
    open();
    // 10:00 UTC is 17:00 in Bangkok; read as local it printed 10:00.
    expect(await screen.findByText('08 DEC 2026 // 17:00 HRS')).toBeTruthy();
  });
});

describe('a mission that is still running', () => {
  // Paused is still running: it is the engine's, and RESUME carries on with it.
  test('(ACTIVE) cannot be replayed or deleted, and nothing can be replayed', () => runningMission('ACTIVE'));
  test('(PAUSED) cannot be replayed or deleted, and nothing can be replayed', () => runningMission('PAUSED'));

  async function runningMission(status: 'ACTIVE' | 'PAUSED') {
    useMissionStore.setState({ activeMission: { ...RUNNING, status } } as any);
    open();
    const replays = await screen.findAllByRole('button', { name: /REPLAY MISSION/i }) as HTMLButtonElement[];
    expect(replays).toHaveLength(2);
    for (const b of replays) expect(b.disabled).toBe(true);
    expect(screen.getAllByText(/End the running mission to replay one/i).length).toBeGreaterThan(0);

    const delRunning = screen.getByRole('button', { name: /Delete mission SOUTH SWEEP/i }) as HTMLButtonElement;
    expect(delRunning.disabled).toBe(true);
    fireEvent.click(delRunning);
    fireEvent.click(delRunning);
    expect(deleteMission).not.toHaveBeenCalled();

    // Another mission can still be deleted: that touches nothing being written.
    const delOther = screen.getByRole('button', { name: /Delete mission NORTH SWEEP/i }) as HTMLButtonElement;
    expect(delOther.disabled).toBe(false);

    fireEvent.click(replays[0]);
    expect(getMissionData).not.toHaveBeenCalled();
    expect(useMissionStore.getState().activeMission?.id).toBe('M-RUN');
  }

  test('is not dropped by a replay that reaches the store anyway', () => {
    useMissionStore.setState({ activeMission: { ...RUNNING } } as any);
    useMissionStore.getState().loadArchive('M-FIELD', [], []);
    const s = useMissionStore.getState();
    expect(s.activeMission?.id).toBe('M-RUN');
    expect(s.viewingMissionId).toBeNull();
  });
});
