<script lang="ts">
  import { tick } from 'svelte';
  import { get } from 'svelte/store';
  import type { ApiError, PortalSnapshot } from '$lib/types';
  import { portal, activePasswords } from '$lib/stores/portal';
  import { modals } from '$lib/stores/modals';
  import { toasts } from '$lib/stores/toasts';
  import { api } from '$lib/api';

  const localTime = new Intl.DateTimeFormat(undefined, { dateStyle: 'medium', timeStyle: 'short' });

  function displayDate(value: string) {
    // Preserve date-only values without inventing a time or shifting the day.
    if (!value.includes('T')) return value;
    const date = new Date(value);
    return Number.isNaN(date.getTime()) ? value : localTime.format(date);
  }

  let revokingName = $state<string | null>(null);
  let refreshing = $state(false);
  let feedback = $state<HTMLDivElement>();
  let message = $state('');
  let failedRefresh = $state.raw<PortalSnapshot>();

  async function restoreFocus(button: HTMLButtonElement) {
    await tick();
    const active = document.activeElement;
    if (!feedback?.isConnected || (active !== document.body && active !== button)) return;
    // Never advance keyboard focus to the next destructive action.
    if (button.isConnected && !button.disabled) button.focus();
    else feedback.focus();
  }

  async function refreshList(retry?: HTMLButtonElement) {
    const before = get(portal).snapshot;
    if (!before || refreshing) return;
    const hadFocus = retry && document.activeElement === retry;
    refreshing = true;
    try {
      const snapshot = await api.fetchSnapshot();
      if (get(portal).snapshot === before) {
        portal.setSnapshot(snapshot);
        failedRefresh = undefined;
      }
    } catch {
      if (get(portal).snapshot === before) {
        failedRefresh = before;
        if (!feedback?.isConnected) toasts.info('Could not refresh app passwords.');
      }
    } finally {
      refreshing = false;
      if (hadFocus) await restoreFocus(retry);
    }
  }

  async function handleRevokePassword(name: string, button: HTMLButtonElement) {
    const initial = get(portal).snapshot;
    if (!initial || revokingName !== null || refreshing) return;
    const hadFocus = document.activeElement === button;
    revokingName = name;
    message = '';
    failedRefresh = undefined;
    try {
      await api.revokeAppPassword(name);
    } catch (err) {
      revokingName = null;
      if (get(portal).snapshot?.account.did !== initial.account.did) return;
      message = (err as ApiError)?.message || 'Failed to revoke app password.';
      if (!feedback?.isConnected) toasts.error(message);
      if (hadFocus) await restoreFocus(button);
      return;
    }

    revokingName = null;
    if (get(portal).snapshot?.account.did !== initial.account.did) return;
    message = `App password “${name}” revoked.`;
    if (!feedback?.isConnected) toasts.success(message);

    // Keep the confirmed removal even if the read fails. A newer snapshot
    // may already contain a different password with the same name.
    if (get(portal).snapshot === initial) {
      portal.patchSnapshot(current => ({
        ...current,
        passwords: current.passwords.filter(password => password.name !== name)
      }));
    }
    if (hadFocus) await restoreFocus(button);
    await refreshList();
  }
</script>

<div class="flex flex-col gap-6">
  <section class="card bg-base-100 shadow-sm">
    <div class="card-body gap-4">
      <div class="flex flex-col sm:flex-row sm:items-center justify-between gap-3">
        <div>
          <span class="text-xs font-semibold uppercase tracking-wider text-base-content/60">Scoped Access</span>
          <h2 class="card-title text-lg">App passwords</h2>
        </div>
        <button
          type="button"
          class="btn btn-primary btn-sm"
          onclick={() => modals.open('app-password')}
        >
          Create password
        </button>
      </div>

      <p class="text-sm text-base-content/70">
        Passwords for clients and bots that do not support OAuth. Each password can be scoped and revoked independently.
      </p>

      <div
        bind:this={feedback}
        role="status"
        aria-label="App password update"
        aria-atomic="true"
        tabindex="-1"
        class={message ? 'min-w-0 rounded-lg bg-base-200 px-3 py-3 text-sm' : 'sr-only'}
      >
        {message}
        {#if failedRefresh && $portal.snapshot === failedRefresh}
          Could not refresh the list.
        {/if}
      </div>

      {#if failedRefresh && $portal.snapshot === failedRefresh}
        <button
          type="button"
          class="btn btn-outline btn-sm self-start"
          disabled={refreshing}
          onclick={(event) => refreshList(event.currentTarget)}
        >{refreshing ? 'Refreshing…' : 'Refresh list'}</button>
      {/if}

      <ul class="divide-y divide-base-300">
        {#each $activePasswords as password (password.name)}
          <li class="flex flex-wrap items-center justify-between gap-3 py-4">
            <div class="min-w-0">
              <h3 class="font-medium">{password.name}</h3>
              <div class="mt-1 space-y-1 text-sm text-base-content/80">
                <p>
                  {#if password.createdAt}
                    Created <time datetime={password.createdAt}>{displayDate(password.createdAt)}</time>
                  {:else}
                    Creation date unavailable
                  {/if}
                </p>
                <p>
                  {#if password.lastUsedAt}
                    Last used <time datetime={password.lastUsedAt}>{displayDate(password.lastUsedAt)}</time>
                  {:else}
                    Last use unavailable
                  {/if}
                </p>
              </div>
              {#if password.scopes?.length}
                <div class="flex flex-wrap gap-1 mt-2">
                  {#each password.scopes as scope (scope)}
                    <span class="badge badge-neutral badge-sm">{scope}</span>
                  {/each}
                </div>
              {:else}
                <p class="mt-2 text-sm">No scopes listed</p>
              {/if}
            </div>
            <button
              type="button"
              class="btn btn-error btn-outline btn-sm"
              disabled={revokingName !== null || refreshing}
              onclick={(event) => handleRevokePassword(password.name, event.currentTarget)}
              aria-label={`Revoke app password ${password.name}`}
            >
              {revokingName === password.name ? 'Revoking…' : 'Revoke'}
            </button>
          </li>
        {:else}
          <li class="py-8 text-center text-sm text-base-content/60">No app passwords configured.</li>
        {/each}
      </ul>

      <div class="alert alert-warning bg-warning/10 border border-warning/20 text-xs text-base-content mt-2">
        <span>App passwords are hashed with Argon2id and cannot be viewed again after creation.</span>
      </div>
    </div>
  </section>
</div>
