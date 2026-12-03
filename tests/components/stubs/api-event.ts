/**
 * `@tauri-apps/api/event`, for component tests.
 *
 * Engine output reaches the page through host events (see `src/lib/ipc.ts`). A
 * component test never starts the engine — it replaces `engineIPC.send` and
 * pushes events into `engineIPC`'s own listener map — so subscribing to the host
 * is a no-op here rather than a call into a runtime jsdom does not have.
 */
export async function listen(_event: string, _handler: (e: unknown) => void): Promise<() => void> {
  return () => {};
}
