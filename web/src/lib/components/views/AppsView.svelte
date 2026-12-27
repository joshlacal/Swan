<script lang="ts">
  import { tick } from 'svelte';
  import type { ApiError, ConnectedApp } from '$lib/types';
  import { portal, activeApps } from '$lib/stores/portal';
  import { toasts } from '$lib/stores/toasts';
  import { api } from '$lib/api';

  let revokingId = $state<string | null>(null);

  let feedback = $state<HTMLDivElement>();
  let revoked = $state<ConnectedApp>();
  // If the refresh fails, keep confirmed grants disabled in the stale list.
  let revokedIds = $state<string[]>([]);
  let error = $state('');

  async function handleRevokeApp(app: ConnectedApp, button: HTMLButtonElement) {
    const hadFocus = document.activeElement === button;
    revokingId = app.id;
    revoked = undefined;
    error = '';
    try {
      await api.revokeConnectedApp(app.id);
      revoked = app;
      revokedIds.push(app.id);
      if (!feedback?.isConnected) toasts.success('Grant revoked.');
      portal.setSnapshot(await api.fetchSnapshot());
    } catch (err) {
      error = revoked
        ? 'Could not update connected apps. Refresh to see the current list.'
        : (err as ApiError)?.message || 'Failed to revoke this grant.';
      if (!feedback?.isConnected) toasts.error(error);
    } finally {
      revokingId = null;
      await tick();
      // A disabled or removed button can leave focus on the document body.
      const active = document.activeElement;
      if (hadFocus && feedback?.isConnected && (active === document.body || active === button)) {
        if (revoked || !button.isConnected) feedback.focus();
        else button.focus();
      }
    }
  }
</script>

<div class="flex flex-col gap-6">
  <section class="card bg-base-100 shadow-sm">
    <div class="card-body gap-4">
      <div class="flex flex-col sm:flex-row sm:items-center justify-between gap-3">
        <div>
          <span class="text-xs font-semibold uppercase tracking-wider text-base-content/60">OAuth Grants</span>
          <h2 class="card-title text-lg">Connected apps</h2>
        </div>
        <span class="badge badge-neutral badge-sm">
          {$activeApps.length} {$activeApps.length === 1 ? 'grant' : 'grants'}
        </span>
      </div>

      <p class="text-sm text-base-content/70">
        Third-party applications authorized to act on your behalf. Revocation takes effect immediately.
      </p>

      <div
        bind:this={feedback}
        tabindex="-1"
        role="status"
        aria-atomic="true"
        class={revoked || error ? 'min-w-0 rounded-lg bg-base-200 text-sm px-2 sm:px-4 py-3' : 'sr-only'}
      >
        {#if revoked}
          <p class="font-semibold">Grant revoked.</p>
          <p class="line-clamp-2" title={revoked.name}>{revoked.name}</p>
          <p class="font-mono text-xs text-base-content/80">{revoked.id}</p>
        {/if}
        {#if error}<p class="font-medium">{error}</p>{/if}
      </div>

      {#if $activeApps.length === 0}
        <div class="py-8 text-center text-sm text-base-content/60">No connected apps found.</div>
      {:else}
        <div class="flex flex-col gap-3">
          {#each $activeApps as app (app.id)}
            {@const removed = revokedIds.includes(app.id)}
            <div class="card card-border bg-base-200/60 p-4">
              <div class="flex flex-col sm:flex-row sm:items-center justify-between gap-4">
                <div class="flex flex-col gap-2 min-w-0">
                  <div class="flex items-baseline gap-2 flex-wrap">
                    {#if app.name}
                      <span class="font-medium text-base-content text-sm">{app.name}</span>
                    {/if}
                    <span class="font-mono break-all text-sm text-base-content/70">{app.id}</span>
                  </div>

                  {#if app.scopes && app.scopes.length > 0}
                    <div class="flex flex-wrap gap-1.5">
                      {#each app.scopes as scope (scope)}
                        <span class="badge badge-neutral badge-sm">{scope}</span>
                      {/each}
                    </div>
                  {/if}

                  <span class="text-xs text-base-content/60">
                    Granted on {app.createdAt || 'recently'}
                  </span>
                </div>

                <div class="shrink-0">
                  <button
                    type="button"
                    class="btn btn-error btn-sm"
                    disabled={revokingId !== null || removed}
                    onclick={(event) => handleRevokeApp(app, event.currentTarget)}
                    aria-label={removed ? `Revoked grant ${app.id}` : `Revoke access for ${app.name}, granted on ${app.createdAt}, grant ${app.id}`}
                  >
                    {#if revokingId === app.id}
                      <span class="loading loading-spinner loading-xs" aria-hidden="true"></span>
                    {:else if removed}
                      Revoked
                    {:else}
                      Revoke
                    {/if}
                  </button>
                </div>
              </div>
            </div>
          {/each}
        </div>
      {/if}

      <div class="alert alert-warning bg-warning/10 border border-warning/20 text-xs text-base-content mt-2">
        <span>Revoking a grant only removes access through that grant. The same app may have other grants.</span>
      </div>
    </div>
  </section>
</div>
