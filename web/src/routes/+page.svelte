<script lang="ts">
  import { onMount, tick } from 'svelte';

  // API Client & Stores
  import { api, bootstrap } from '$lib/api';
  import {
    portal,
    SECTIONS,
    currentAccount,
    type NavigationSection
  } from '$lib/stores/portal';
  import { modals } from '$lib/stores/modals';
  import { stepup } from '$lib/stores/stepup';
  import { toasts } from '$lib/stores/toasts';

  // Section Views
  import OverviewView from '$lib/components/views/OverviewView.svelte';
  import ProfileView from '$lib/components/views/ProfileView.svelte';
  import SecurityView from '$lib/components/views/SecurityView.svelte';
  import RecoveryView from '$lib/components/views/RecoveryView.svelte';
  import SessionsView from '$lib/components/views/SessionsView.svelte';
  import AppsView from '$lib/components/views/AppsView.svelte';
  import PasswordsView from '$lib/components/views/PasswordsView.svelte';
  import ExportView from '$lib/components/views/ExportView.svelte';
  import LifecycleView from '$lib/components/views/LifecycleView.svelte';

  // Modal Dialogs
  import StepUpModal from '$lib/components/modals/StepUpModal.svelte';
  import AppPasswordModal from '$lib/components/modals/AppPasswordModal.svelte';
  import PasskeyEnrollModal from '$lib/components/modals/PasskeyEnrollModal.svelte';
  import TotpEnrollModal from '$lib/components/modals/TotpEnrollModal.svelte';
  import RecoveryRotateModal from '$lib/components/modals/RecoveryRotateModal.svelte';
  import DidWebModal from '$lib/components/modals/DidWebModal.svelte';
  import ExportModal from '$lib/components/modals/ExportModal.svelte';
  import LifecycleModal from '$lib/components/modals/LifecycleModal.svelte';

  // UI Primitives
  import ToastContainer from '$lib/components/ui/ToastContainer.svelte';
  import SectionIcon from '$lib/components/ui/SectionIcon.svelte';

  // Component Reactive State
  let handle = $state('');
  let password = $state('');
  let signingIn = $state(false);
  let loginError = $state('');
  let handleInput = $state<HTMLInputElement>();
  let hadAccount = false;

  // A refresh can expire the session while a dialog owns keyboard focus.
  // Clear the stack before another account can mount its dialog controllers.
  $effect(() => {
    const signedIn = Boolean($portal.snapshot);
    if (hadAccount && !signedIn) {
      stepup.cancelStepUp();
      modals.closeAll();
      void tick().then(() => handleInput?.focus());
    }
    hadAccount = signedIn;
  });

  const currentSection = $derived(
    SECTIONS.find((s) => s.id === $portal.activeTab) ?? SECTIONS[0]
  );

  let pendingLoad = $state<symbol>();

  async function loadPortal() {
    // Refresh is available across sections. A slower request must not replace
    // a newer result or a snapshot updated by a different account action.
    const load = Symbol();
    pendingLoad = load;
    const initial = $portal.snapshot;
    const isCurrent = () => pendingLoad === load && $portal.snapshot === initial;

    portal.setLoading(true);
    portal.setError(null);
    try {
      await bootstrap();
      const snapshot = await api.fetchSnapshot();
      if (isCurrent()) portal.setSnapshot(snapshot);
    } catch (caught) {
      // The API throws a structured response even for an ordinary signed-out visit.
      const signedOut = caught && typeof caught === 'object' && 'status' in caught && caught.status === 401;
      if (signedOut) {
        portal.reset();
      } else if (isCurrent()) {
        portal.setError('Couldn’t load your account. Check your connection and try again.');
      }
    } finally {
      if (pendingLoad === load) {
        pendingLoad = undefined;
        portal.setLoading(false);
      }
    }
  }

  async function retryInitialLoad() {
    await loadPortal();
    // The retry button disappears on success, even when the URL has no hash.
    if ($portal.snapshot) await showSection(sectionFromUrl());
  }

  function sectionFromUrl(): NavigationSection {
    const hash = window.location.hash.slice(1);
    return SECTIONS.find(({ id }) => id === hash)?.id ?? 'overview';
  }

  // Back and Forward can change the hash while a dialog owns focus.
  // Keep its opener mounted and apply only the last destination on close.
  let pendingSection = $state<NavigationSection>();
  $effect(() => {
    if (!pendingSection || $modals.active) return;
    const section = pendingSection;
    pendingSection = undefined;
    if ($portal.snapshot && section !== $portal.activeTab) void showSection(section);
  });

  onMount(() => {
    const syncSection = () => { pendingSection = sectionFromUrl(); };
    window.addEventListener('hashchange', syncSection);
    void loadPortal().then(syncSection);
    return () => window.removeEventListener('hashchange', syncSection);
  });

  async function signIn(e: SubmitEvent) {
    e.preventDefault();
    if (!handle.trim() || !password) return;

    signingIn = true;
    loginError = '';
    try {
      const result = await api.login({ handle: handle.trim(), password });
      portal.setSnapshot(result.snapshot);
      portal.selectTab(sectionFromUrl());
      toasts.success('Signed in successfully.');
      password = '';
    } catch (caught) {
      loginError = caught instanceof Error ? caught.message : 'Sign-in was not accepted.';
    } finally {
      signingIn = false;
    }
  }

  async function signOut() {
    try {
      await api.logout();
      toasts.info('Signed out of management session.');
    } catch {
      // Non-blocking logout error
    } finally {
      portal.reset();
    }
  }

  let heading = $state<HTMLHeadingElement>();

  function handleSelectSection(sectionId: NavigationSection, focus: 'heading' | 'picker' = 'heading') {
    if (sectionId !== sectionFromUrl()) window.location.hash = sectionId;
    return showSection(sectionId, focus);
  }

  async function showSection(sectionId: NavigationSection, focus: 'heading' | 'picker' = 'heading') {
    portal.selectTab(sectionId);
    await tick();
    // Native select typeahead can emit several changes before the user finishes typing.
    if (focus === 'heading') heading?.focus({ preventScroll: true });
    // With enlarged text or a short viewport the header can push the
    // focused picker or heading below the fold even at the top of the page.
    const target = focus === 'heading' ? heading : document.activeElement;
    if (target && (target === heading || target instanceof HTMLSelectElement)
      && target.getBoundingClientRect().bottom + window.scrollY > window.innerHeight) {
      target.scrollIntoView({ block: 'center' });
    } else {
      window.scrollTo({ top: 0 });
    }
  }
</script>

<svelte:head>
  <title>{$portal.snapshot ? currentSection.label : 'Account'} · Swan</title>
  <meta name="description" content="Account management for Swan." />
</svelte:head>

{#snippet wordmark()}
  <span class="wordmark">
    <svg width="38" height="34" viewBox="0 0 44 38" aria-hidden="true" fill="currentColor">
      <path d="M2 12C8 18 19 11 28 23c3-7-7-12-3-19 3-5 11-4 12 2l6 4-9-1c-1-4-7-3-5 2 2 5 10 10 7 16-4 8-24 7-30-3 7 3 13 3 17 2C12 26 5 21 2 12Z"/>
      <path d="M4 34q9-2 17 0t19 0q-8 5-19 2T4 34Z"/>
    </svg>
    Swan
  </span>
{/snippet}

{#if $portal.loading}
  <main class="min-h-screen flex flex-col items-center justify-center gap-3 p-4" aria-live="polite">
    <span class="loading loading-spinner loading-lg text-primary"></span>
    <p class="text-sm text-base-content/60">Loading account…</p>
  </main>
{:else if !$portal.snapshot}
  <main class="sign-in min-h-screen flex items-center justify-center p-4" aria-labelledby="sign-in-title">
    <div class="card bg-base-100 w-full max-w-sm shadow-sm">
      <div class="card-body gap-4">
        {@render wordmark()}
        <h1 class="text-2xl font-semibold" id="sign-in-title">Sign in to your account</h1>

        {#if $portal.error}
          <div class="alert alert-error text-sm" role="alert">
            <span>{$portal.error}</span>
            <button type="button" class="btn btn-xs btn-outline" onclick={retryInitialLoad}>Retry</button>
          </div>
        {/if}

        {#if loginError}
          <div class="alert alert-error text-sm" role="alert">
            <span>{loginError}</span>
          </div>
        {/if}

        <form class="flex flex-col gap-3" onsubmit={signIn}>
          <div class="grid gap-1">
            <label class="font-medium" for="handle">Handle or DID</label>
            <input
              id="handle"
              class="input w-full"
              bind:this={handleInput}
              bind:value={handle}
              autocomplete="username"
              autocapitalize="none"
              spellcheck="false"
              placeholder="alice.swan.place"
              required
              maxlength="2048"
              disabled={signingIn}
            />
          </div>

          <div class="grid gap-1">
            <label class="font-medium" for="password">Password</label>
            <input
              id="password"
              class="input w-full"
              type="password"
              bind:value={password}
              autocomplete="current-password"
              placeholder="••••••••••••"
              required
              maxlength="4096"
              disabled={signingIn}
            />
          </div>

          <button
            type="submit"
            class="btn btn-primary w-full mt-2"
            disabled={signingIn || !handle.trim() || !password}
          >
            {#if signingIn}
              <span class="loading loading-spinner loading-sm"></span> Signing in…
            {:else}
              Sign in
            {/if}
          </button>
        </form>

        <div class="text-center">
          <a class="link text-sm text-base-content/70 hover:text-base-content" href="/oauth/authorize">
            Use OAuth
          </a>
        </div>
      </div>
    </div>
  </main>
{:else}
  <button
    type="button"
    class="sr-only focus:not-sr-only focus:btn"
    onclick={() => heading?.focus()}
  >Skip to account content</button>
  <header class="portal-header">
    <div class="portal-width flex flex-wrap items-center gap-x-3 gap-y-2 py-4 sm:flex-nowrap">
      {@render wordmark()}
      <span
        id="signed-in-account"
        class="order-last min-w-0 basis-full text-sm font-medium wrap-anywhere sm:order-none sm:ms-auto sm:basis-auto sm:text-base"
      >
        {#if $currentAccount?.handle}@{$currentAccount.handle}{:else}{$currentAccount?.did}{/if}
      </span>
      <button
        type="button"
        class="btn btn-outline ms-auto shrink-0 sm:ms-0"
        aria-describedby="signed-in-account"
        onclick={signOut}
      >Sign out</button>
    </div>
  </header>

  <div class="portal-width portal-layout">
    <nav aria-label="Account sections">
      <select
        aria-label="Account section"
        class="select w-full md:hidden"
        value={$portal.activeTab}
        onchange={(event) => handleSelectSection(event.currentTarget.value as NavigationSection, 'picker')}
      >
        {#each SECTIONS as section (section.id)}
          <option value={section.id}>{section.label}</option>
        {/each}
      </select>
      <div class="hidden md:grid gap-1">
        {#each SECTIONS as section (section.id)}
          <button
            type="button"
            class="section-link"
            aria-current={$portal.activeTab === section.id ? 'page' : undefined}
            onclick={() => handleSelectSection(section.id)}
          >
            <SectionIcon section={section.id} />
            {section.label}
          </button>
        {/each}
      </div>
    </nav>

    <main class="min-w-0">
      <div class="flex flex-wrap items-center justify-between gap-2 mb-5">
        <h1 bind:this={heading} tabindex="-1" class="section-title">{currentSection.label}</h1>
        <button type="button" class="btn btn-ghost gap-2 px-2" onclick={loadPortal} aria-label="Refresh data" aria-busy={!!pendingLoad}>
          {#if pendingLoad}
            <span class="text-xs font-normal">Refreshing…</span>
          {:else if $portal.lastUpdated}
            <span class="text-xs text-base-content/75 font-normal">
              Updated {new Date($portal.lastUpdated).toLocaleTimeString([], { hour: 'numeric', minute: '2-digit' })}
            </span>
          {/if}
          <svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">
            <path d="M20 10a8 8 0 1 0-1 7M20 4v6h-6"/>
          </svg>
        </button>
      </div>
      {#if $portal.error}
        <div class="alert alert-warning mb-4" role="alert">
          Couldn’t refresh your account. Showing the last available details.
          <button type="button" class="btn btn-sm btn-outline" onclick={loadPortal}>Retry</button>
        </div>
      {/if}
      <div class="view-viewport">
        {#if $portal.activeTab === 'overview'}
          <OverviewView onSelect={handleSelectSection} />
        {:else if $portal.activeTab === 'profile'}
          <ProfileView />
        {:else if $portal.activeTab === 'security'}
          <SecurityView />
        {:else if $portal.activeTab === 'recovery'}
          <RecoveryView />
        {:else if $portal.activeTab === 'sessions'}
          <SessionsView />
        {:else if $portal.activeTab === 'apps'}
          <AppsView />
        {:else if $portal.activeTab === 'passwords'}
          <PasswordsView />
        {:else if $portal.activeTab === 'export'}
          <ExportView />
        {:else if $portal.activeTab === 'lifecycle'}
          <LifecycleView />
        {/if}
      </div>
    </main>
  </div>
{/if}

{#if $portal.snapshot}
  <StepUpModal />

  <AppPasswordModal
    isOpen={$modals.active?.type === 'app-password' || $modals.active?.type === 'app-password-create' || modals.isOpen('app-password')}
    onClose={() => modals.close('app-password')}
  />

  <PasskeyEnrollModal
    isOpen={$modals.active?.type === 'passkey-enroll' || modals.isOpen('passkey-enroll')}
    onClose={() => modals.close('passkey-enroll')}
  />

  <TotpEnrollModal
    isOpen={$modals.active?.type === 'totp-enroll' || modals.isOpen('totp-enroll')}
    onClose={() => modals.close('totp-enroll')}
  />

  <RecoveryRotateModal
    isOpen={$modals.active?.type === 'recovery-rotate' || modals.isOpen('recovery-rotate')}
    onClose={() => modals.close('recovery-rotate')}
  />

  <DidWebModal
    isOpen={$modals.active?.type === 'did-web' || modals.isOpen('did-web')}
    initialMode={($modals.active?.payload?.mode ?? $modals.active?.payload?.initialMode ?? 'new') as 'new' | 'rotate' | 'remove'}
    onClose={() => modals.close('did-web')}
  />

  <ExportModal
    isOpen={$modals.active?.type === 'export' || modals.isOpen('export')}
    onClose={() => modals.close('export')}
  />

  <LifecycleModal
    isOpen={$modals.active?.type === 'lifecycle-deactivate' || $modals.active?.type === 'lifecycle-delete' || $modals.active?.type === 'lifecycle' || modals.isOpen('lifecycle-deactivate') || modals.isOpen('lifecycle-delete')}
    mode={$modals.active?.type === 'lifecycle-delete' || $modals.active?.payload?.mode === 'delete' ? 'delete' : 'deactivate'}
    onClose={() => modals.close()}
  />
{/if}

<!-- Toast Notifications Mount -->
<ToastContainer position="bottom-right" />

<style>
  /* Limit gutters as text grows, leaving the fields and labels at the user's chosen size. */
  @media (max-width: 40rem) {
    .sign-in {
      padding: min(1rem, 3vw);
    }
    .sign-in .card-body {
      padding: min(1.5rem, 5vw);
      gap: min(1rem, 5vw);
    }
    .sign-in h1 {
      text-wrap: balance;
    }
    /* Keep the focus ring visible when Tab scrolls a field to the screen edge. */
    .sign-in :is(.input, .btn, .link) {
      scroll-margin-block: .5rem;
    }
    .sign-in .input {
      padding-inline: min(.75rem, 4vw);
    }
  }
  @media (max-width: 24rem) {
    .sign-in {
      padding: 0;
      background: var(--color-base-100);
    }
    .sign-in .card {
      box-shadow: none;
    }
    .sign-in .card-body {
      padding-block: 1.25rem;
    }
  }
</style>
