<script lang="ts">
  import {
    currentAccount,
    currentIdentity,
    activeSessions,
    activeApps,
    activePasswords,
    enabledFactors,
    type NavigationSection
  } from '$lib/stores/portal';
  import { modals } from '$lib/stores/modals';
  import CopyButton from '$lib/components/ui/CopyButton.svelte';
  import SectionIcon from '$lib/components/ui/SectionIcon.svelte';

  let { onSelect }: { onSelect: (section: NavigationSection) => void } = $props();

  const hasRecovery = $derived($enabledFactors.some((factor) => factor.kind === 'recoveryCode'));
  const signInMethods = $derived(
    $enabledFactors.filter((factor) => factor.kind === 'passkey' || factor.kind === 'totp')
  );
</script>

{#snippet accessRow(section: NavigationSection, label: string, summary: string | number)}
  <button type="button" class="access-row" onclick={() => onSelect(section)}>
    <SectionIcon {section} />
    <span class="font-medium">{label}</span>
    <span class="text-sm text-base-content/80 text-end">{summary}</span>
    <svg width="16" height="16" viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.5" aria-hidden="true">
      <path d="m6 3 5 5-5 5"/>
    </svg>
  </button>
{/snippet}

<div class="grid gap-5">
  <section class="identity-panel" aria-label="Account identity">
    <div class="flex flex-wrap items-center justify-between gap-2">
      <h2 class="text-xl font-semibold">{#if $currentAccount?.handle}@{$currentAccount.handle}{:else}Account{/if}</h2>
      <button type="button" class="btn btn-ghost text-primary" onclick={() => onSelect('profile')}>
        View profile
      </button>
    </div>
    {#if $currentAccount?.did}
      <div class="flex items-center gap-2">
        <span class="font-mono text-sm break-all">{$currentAccount.did}</span>
        <CopyButton text={$currentAccount.did} title="Copy DID" variant="icon" />
      </div>
    {/if}
    <p class="text-sm mt-2">
      Identity status
      <span class="font-semibold capitalize">{$currentIdentity?.state || 'Unavailable'}</span>
    </p>
  </section>

  <section class="card bg-base-100 border border-base-300" aria-labelledby="access-heading">
    <h2 class="px-5 pt-5 pb-2 font-semibold text-lg" id="access-heading">Account access</h2>
    <div class="divide-y divide-base-200">
      {@render accessRow('security', 'Passkeys & authenticators', signInMethods.length)}
      {@render accessRow('recovery', 'Recovery codes', hasRecovery ? 'Configured' : 'Not configured')}
      {@render accessRow('sessions', 'Active sessions', $activeSessions.length)}
      {@render accessRow('apps', 'Connected apps', $activeApps.length)}
      {@render accessRow('passwords', 'App passwords', $activePasswords.length)}
    </div>
  </section>

  <section aria-labelledby="actions-heading">
    <h2 class="font-semibold text-lg mb-3" id="actions-heading">Quick actions</h2>
    <div class="flex flex-wrap gap-3">
      <button type="button" class="btn btn-primary" onclick={() => modals.open('passkey-enroll')}>
        Add passkey
      </button>
      <button type="button" class="btn" onclick={() => modals.open('app-password')}>
        Add app password
      </button>
      <button type="button" class="btn" onclick={() => modals.open('export')}>
        Export data
      </button>
    </div>
  </section>
</div>

<style>
  .identity-panel {
    padding: 1rem 1.25rem 1.25rem;
    background: var(--swan-tint);
    border-radius: var(--radius-box);
  }
  .access-row {
    cursor: pointer;
    display: grid;
    grid-template-columns: auto 1fr auto auto;
    align-items: center;
    gap: .75rem;
    width: 100%;
    padding: 1rem 1.25rem;
    text-align: start;
  }
  .access-row:last-child {
    border-radius: 0 0 var(--radius-box) var(--radius-box);
  }
  .access-row:hover {
    background-color: var(--swan-tint);
  }
  .access-row :global(svg) {
    color: var(--color-primary);
  }
  @media (max-width: 26rem) {
    .access-row {
      gap: .5rem;
      padding: 1rem;
      font-size: .875rem;
    }
  }
</style>
