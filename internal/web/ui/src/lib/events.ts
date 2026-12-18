import type { UIEvent } from '../api/types';

/** watch opens the server-sent events and calls on for each one; the browser reconnects by itself. It answers what
 * stops the watch. A page that reconnects reads its list again: events are hints, and none are kept for it. */
export function watch(on: (e: UIEvent) => void, reconnected: () => void): () => void {
  const source = new EventSource('/ui/api/events');
  let opened = false;
  source.onopen = () => {
    if (opened) reconnected();
    opened = true;
  };
  source.onmessage = (m: MessageEvent<string>) => {
    try {
      on(JSON.parse(m.data) as UIEvent);
    } catch {
      // A line that is not an event is not one.
    }
  };
  return () => source.close();
}
