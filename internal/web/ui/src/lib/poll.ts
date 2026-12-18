/** every calls f now and then every ms while the page is visible, and answers what stops it. A page that comes back
 * to the front calls f at once. */
export function every(ms: number, f: () => void | Promise<void>): () => void {
  const tick = () => {
    if (document.visibilityState === 'visible') void f();
  };
  const timer = setInterval(tick, ms);
  document.addEventListener('visibilitychange', tick);
  return () => {
    clearInterval(timer);
    document.removeEventListener('visibilitychange', tick);
  };
}
