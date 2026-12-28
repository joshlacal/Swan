<script lang="ts">
  import { tick } from 'svelte';
  import { portal, activeSessions } from '$lib/stores/portal';
  import { toasts } from '$lib/stores/toasts';
  import { api } from '$lib/api';

  let revokingId = $state<string | null>(null);
  let revokingOthers = $state(false);

  const canRevokeOthers = $derived(
    $activeSessions.filter((s) => !s.current).length > 0 && !revokingOthers
  );

  let feedback = $state<HTMLDivElement>();
  let success = $state<{ summary: string; device?: string }>();
  let error = $state('');

  // Keep long device names in the document flow. If the reader has already
  // left this section, use the usual notification without moving their focus.
  function reportSuccess(summary: string, device?: string) {
    if (feedback?.isConnected) success = { summary, device };
    else toasts.success(summary);
  }

  function reportError(text: string) {
    if (feedback?.isConnected) error = text;
    else toasts.error(text);
  }

  function beginAction(button: HTMLButtonElement) {
    const hadFocus = document.activeElement === button;
    success = undefined;
    error = '';
    return async () => {
      await tick();
      // WebKit can still report the disabled action as focused until the next paint.
      const active = document.activeElement;
      if (!hadFocus || (active !== document.body && active !== button) || !feedback?.isConnected) return;
      // Never put focus automatically on another destructive action.
      if (error && !success && button.isConnected && !button.disabled) button.focus();
      else feedback.focus();
    };
  }

  async function handleRevokeSession(sessionId: string, sessionLabel: string, button: HTMLButtonElement) {
    const restoreFocus = beginAction(button);
    revokingId = sessionId;
    try {
      await api.revokeSession(sessionId);
      reportSuccess('Session revoked.', sessionLabel);
      const snapshot = await api.fetchSnapshot();
      portal.setSnapshot(snapshot);
    } catch (err: unknown) {
      reportError((err as { message?: string })?.message || 'Failed to revoke session.');
    } finally {
      revokingId = null;
      await restoreFocus();
    }
  }

  async function handleRevokeOthers(button: HTMLButtonElement) {
    if (!canRevokeOthers) return;
    const restoreFocus = beginAction(button);
    revokingOthers = true;
    try {
      await api.revokeOtherSessions();
      reportSuccess(
        'All other management and legacy sessions were signed out. Connected OAuth apps are managed in Connected apps.'
      );
      const snapshot = await api.fetchSnapshot();
      portal.setSnapshot(snapshot);
    } catch (err: unknown) {
      reportError((err as { message?: string })?.message || 'Failed to sign out other sessions.');
    } finally {
      revokingOthers = false;
      await restoreFocus();
    }
  }
</script>

<div class="flex flex-col gap-6">
  <section class="card bg-base-100 shadow-sm">
    <div class="card-body gap-4">
      <div class="flex flex-col sm:flex-row sm:items-center justify-between gap-3">
        <div>
          <span class="text-xs font-semibold uppercase tracking-wider text-base-content/60">Devices & Access</span>
          <h2 class="card-title text-lg">Active sessions</h2>
        </div>
        <button
          type="button"
          class="btn btn-outline btn-error btn-sm"
          disabled={!canRevokeOthers}
          onclick={(event) => handleRevokeOthers(event.currentTarget)}
        >
          {#if revokingOthers}
            <span class="loading loading-spinner loading-xs" aria-hidden="true"></span>
            Signing out others…
          {:else}
            Sign out others
          {/if}
        </button>
      </div>

      <p class="text-sm text-base-content/70">
        Review signed-in browsers and legacy clients. Connected OAuth apps are managed in Connected apps.
      </p>

      <div
        bind:this={feedback}
        tabindex="-1"
        role="status"
        aria-atomic="true"
        class={success || error ? 'min-w-0 rounded-lg bg-base-200 text-sm px-4 py-3' : 'sr-only'}
      >
        {#if success}
          <p class="font-semibold">{success.summary}</p>
          {#if success.device}
            <p class="truncate text-base-content/80" title={success.device}>{success.device}</p>
          {/if}
        {/if}
        {#if error}<p class="font-medium">{error}</p>{/if}
      </div>

      <ul class="divide-y divide-base-300">
        {#each $activeSessions as session (session.id)}
          <li class="flex flex-wrap items-center justify-between gap-3 py-4">
            <div class="min-w-0">
              <h3 class="font-medium">{session.label}</h3>
              <p class="mt-1 text-sm text-base-content/75">
                <span class="capitalize">{session.kind}</span> · {session.lastSeen}
              </p>
            </div>
            {#if session.current}
              <span class="badge badge-neutral">This session</span>
            {:else}
              <button
                type="button"
                class="btn btn-error btn-outline btn-sm"
                disabled={revokingId === session.id}
                onclick={(event) => handleRevokeSession(session.id, session.label, event.currentTarget)}
                aria-label={`Revoke session ${session.label}`}
              >
                {revokingId === session.id ? 'Revoking…' : 'Revoke'}
              </button>
            {/if}
          </li>
        {:else}
          <li class="py-8 text-center text-sm text-base-content/60">No active sessions found.</li>
        {/each}
      </ul>
    </div>
  </section>
</div>
