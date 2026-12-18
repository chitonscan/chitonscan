import type { Me, SignedIn } from '../api/types';
import { get, ProblemError, setHooks } from './http';
import { navigate, route, safeNext } from './router.svelte';

/** Where the signed-in state stands: asking, signed out, owing a second factor, owing a new password, or in. */
export type Phase = 'loading' | 'out' | 'mfa' | 'password' | 'in';

export const session = $state<{
  phase: Phase;
  me: Me | null;
  /** The sign-in said a second factor is to be set up, not just shown (kept in memory only). */
  enrol: boolean;
  /** Where to go once signed in. */
  next: string;
  /** The service said a dependency of it is down. */
  down: string;
}>({ phase: 'loading', me: null, enrol: false, next: '/', down: '' });

setHooks(
  (e: ProblemError) => {
    if (e.status === 401) {
      // Where the user was, to come back to (the first visit, or a session that ended while it was open).
      if (session.phase === 'in' || session.phase === 'loading') session.next = safeNext(route.path + location.search);
      session.phase = 'out';
      session.me = null;
    } else if (e.status === 403 && e.code === 'mfa_required') {
      session.phase = 'mfa';
    } else if (e.status === 403 && e.code === 'password_change_required') {
      session.phase = 'password';
    } else if (e.status === 503 || e.status === 0) {
      session.down = e.status === 0 ? 'The service cannot be reached.' : 'A part of the service is not available.';
    }
  },
  () => {
    session.down = '';
  },
);

/** refresh asks who is signed in, and what they still owe before they are. */
export async function refresh(): Promise<void> {
  try {
    session.me = await get<Me>('/ui/api/me');
    session.phase = 'in';
  } catch (e) {
    if (!(e instanceof ProblemError)) throw e;
    session.me = null;
    // The hook has set the phase for the refusals that mean one; any other leaves the page to say so.
    if (session.phase === 'in' || session.phase === 'loading') session.phase = 'out';
  }
}

/** signedIn takes what local sign-in answered, and goes on to what it says is owed. */
export async function signedIn(s: SignedIn): Promise<void> {
  session.enrol = s.enrol;
  if (s.mfaPending) {
    session.phase = 'mfa';
    return;
  }
  await refresh();
  finish();
}

/** finish goes to where the user was going, once the session is complete. */
export function finish(): void {
  if (session.phase !== 'in') return;
  const to = safeNext(session.next);
  session.next = '/';
  navigate(to, true);
}

/** reset forgets the user, as sign-out does. */
export function reset(): void {
  session.me = null;
  session.phase = 'out';
  session.enrol = false;
  session.next = '/';
}
