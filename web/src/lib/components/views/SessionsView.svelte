<script lang="ts">
  import { portal, activeSessions } from '$lib/stores/portal';
  import { toasts } from '$lib/stores/toasts';
  import { api } from '$lib/api';

  let revokingId = $state<string | null>(null);
  let revokingOthers = $state(false);

  const canRevokeOthers = $derived(
    $activeSessions.filter((s) => !s.current).length > 0 && !revokingOthers
  );

  async function handleRevokeSession(sessionId: string, sessionLabel: string) {
    revokingId = sessionId;
    try {
      await api.revokeSession(sessionId);
      toasts.success(`Session "${sessionLabel}" revoked.`);
      const snapshot = await api.fetchSnapshot();
      portal.setSnapshot(snapshot);
    } catch (err: any) {
      toasts.error(err.message || 'Failed to revoke session.');
    } finally {
      revokingId = null;
    }
  }

  async function handleRevokeOthers() {
    if (!canRevokeOthers) return;
    revokingOthers = true;
    try {
      await api.revokeOtherSessions();
      toasts.success('All other sessions were signed out.');
      const snapshot = await api.fetchSnapshot();
      portal.setSnapshot(snapshot);
    } catch (err: any) {
      toasts.error(err.message || 'Failed to sign out other sessions.');
    } finally {
      revokingOthers = false;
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
          onclick={handleRevokeOthers}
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
        Review signed-in browsers and apps. Revoking a session signs that client out.
      </p>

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
                onclick={() => handleRevokeSession(session.id, session.label)}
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
