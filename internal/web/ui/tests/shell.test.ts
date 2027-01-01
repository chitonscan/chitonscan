import { fireEvent, render, screen, within } from '@testing-library/svelte';
import { beforeEach, describe, expect, it } from 'vitest';
import Shell from '../src/Shell.svelte';
import { navigate } from '../src/lib/router.svelte';
import { reset, session } from '../src/lib/session.svelte';
import { me, serve } from './helpers';

beforeEach(() => {
  reset();
  navigate('/keys');
  serve({ 'GET /ui/api/tokens': { body: { items: [] } } });
  session.phase = 'in';
});

const links = (section: string) =>
  within(screen.getByRole('list', { name: section }))
    .getAllByRole('link')
    .map((a) => a.textContent?.trim());

describe('the menu', () => {
  it('leaves out a section with no page for this user', () => {
    session.me = me() as never;
    render(Shell);
    expect(links('Scanning')).toEqual(['Scans', 'Upload']);
    expect(links('Your account')).toEqual(['API keys', 'Account']);
    expect(screen.queryByRole('list', { name: 'Manage' })).toBeNull();
  });

  it('gives an administrator the pages that manage the service', () => {
    session.me = me({ isAdmin: true, isAccountAdmin: true }) as never;
    render(Shell);
    expect(links('Manage')).toEqual(['Operations', 'Configuration', 'Administration']);
  });

  it('marks the current page', () => {
    session.me = me() as never;
    render(Shell);
    expect(screen.getByRole('link', { name: 'API keys' })).toHaveAttribute('aria-current', 'page');
    expect(screen.getByRole('link', { name: 'Scans' })).not.toHaveAttribute('aria-current');
  });

  it('gives the focus back to its button when Escape closes it from a link', async () => {
    session.me = me() as never;
    render(Shell);
    const button = screen.getByRole('button', { name: 'Menu' });
    await fireEvent.click(button);
    screen.getByRole('link', { name: 'Upload' }).focus();
    await fireEvent.keyDown(window, { key: 'Escape' });
    expect(button).toHaveFocus();
  });

  it('opens from its button, and closes on a page chosen or Escape', async () => {
    session.me = me() as never;
    render(Shell);
    const button = screen.getByRole('button', { name: 'Menu' });
    expect(button).toHaveAttribute('aria-expanded', 'false');
    await fireEvent.click(button);
    expect(button).toHaveAttribute('aria-expanded', 'true');
    await fireEvent.keyDown(window, { key: 'Escape' });
    expect(button).toHaveAttribute('aria-expanded', 'false');
    await fireEvent.click(button);
    await fireEvent.click(screen.getByRole('link', { name: 'API keys' }));
    expect(button).toHaveAttribute('aria-expanded', 'false');
  });
});
