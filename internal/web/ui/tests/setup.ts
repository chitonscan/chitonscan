import '@testing-library/jest-dom/vitest';
import { cleanup } from '@testing-library/svelte';
import { afterEach, vi } from 'vitest';

/** An event source that never connects: pages under test do not wait for events. */
class QuietSource {
  onopen: (() => void) | null = null;
  onmessage: ((m: MessageEvent<string>) => void) | null = null;
  close(): void {}
}
vi.stubGlobal('EventSource', QuietSource);

afterEach(() => {
  cleanup();
  vi.unstubAllGlobals();
  vi.stubGlobal('EventSource', QuietSource);
});
