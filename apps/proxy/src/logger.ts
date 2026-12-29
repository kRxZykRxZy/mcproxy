import { insertToolCall, type InsertToolCallInput, type Db } from '@mcproxy/db';

/**
 * Asynchronous, batched tool-call logging (§5.2/§3.3). Writes are enqueued and flushed on a
 * timer and/or when the batch exceeds a threshold, so the client response is never blocked on the
 * DB write. Logging is FAIL-OPEN: if the DB write fails, the proxy continues and the drop is
 * counted + surfaced (alerts/observability), never thrown into the request path. Policy/auth are
 * fail-closed (handled upstream of this buffer).
 */
export interface LoggerStats {
  queued: number;
  dropped: number;
  flushes: number;
}

export function createLogBuffer(db: Db, opts?: { flushIntervalMs?: number; batchSize?: number }) {
  const flushIntervalMs = opts?.flushIntervalMs ?? 200;
  const batchSize = opts?.batchSize ?? 20;
  const queue: InsertToolCallInput[] = [];
  const stats: LoggerStats = { queued: 0, dropped: 0, flushes: 0 };

  let flushing = false;
  let timer: NodeJS.Timeout | undefined;

  const flush = async (): Promise<void> => {
    if (flushing || queue.length === 0) return;
    const batch = queue.splice(0, batchSize);
    flushing = true;
    try {
      await Promise.all(batch.map((row) => insertToolCall(db, row)));
      stats.queued += batch.length;
      stats.flushes += 1;
    } catch {
      stats.dropped += batch.length;
      // fail-open: do not throw
    } finally {
      flushing = false;
    }
  };

  // opportunistic flush loop
  timer = setInterval(() => void flush(), flushIntervalMs);
  timer.unref?.();

  const log = (row: InsertToolCallInput): void => {
    queue.push(row);
    if (queue.length >= batchSize) void flush();
  };

  const stop = (): void => {
    if (timer) clearInterval(timer);
    timer = undefined;
  };

  return { log, flush, stop, stats };
}

export type LogBuffer = ReturnType<typeof createLogBuffer>;