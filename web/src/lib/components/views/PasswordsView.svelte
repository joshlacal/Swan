<script lang="ts">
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

  async function handleRevokePassword(name: string) {
    revokingName = name;
    try {
      await api.revokeAppPassword(name);
      toasts.success(`App password "${name}" revoked.`);
      const snapshot = await api.fetchSnapshot();
      portal.setSnapshot(snapshot);
    } catch (err: any) {
      toasts.error(err.message || 'Failed to revoke app password.');
    } finally {
      revokingName = null;
    }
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
                  {#each password.scopes as scope}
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
              disabled={revokingName === password.name}
              onclick={() => handleRevokePassword(password.name)}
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
