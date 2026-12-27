<script lang="ts">
  import { tick } from 'svelte';
  import Modal from '$lib/components/ui/Modal.svelte';
  import { fetchPublicRepository } from '$lib/api';
  import { currentAccount } from '$lib/stores/portal';

  interface Props {
    isOpen?: boolean;
    onClose?: () => void;
  }

  let { isOpen = true, onClose }: Props = $props();
  const did = $derived($currentAccount?.lifecycle === 'active' ? $currentAccount.did : null);
  let request: AbortController | null = null;
  let loading = $state(false);
  let failed = $state(false);
  let download = $state('');
  let save = $state<HTMLAnchorElement>();
  let prepare = $state<HTMLButtonElement>();

  // The portal keeps dialogs mounted between visits. Release the file and
  // stop any outstanding transfer on close, account change or unmount.
  $effect(() => {
    if (!isOpen || !did) return;
    return () => {
      request?.abort();
      request = null;
      if (download) URL.revokeObjectURL(download);
      download = '';
      loading = false;
      failed = false;
    };
  });

  async function prepareFile() {
    if (!did || loading) return;
    const controller = new AbortController();
    request = controller;
    loading = true;
    failed = false;
    try {
      const file = await fetchPublicRepository(did, controller.signal);
      if (controller.signal.aborted) return;
      const moveFocus = document.activeElement === prepare;
      download = URL.createObjectURL(file);
      await tick();
      if (moveFocus && !controller.signal.aborted) save?.focus();
    } catch {
      if (!controller.signal.aborted) failed = true;
    } finally {
      if (request === controller) {
        request = null;
        loading = false;
      }
    }
  }
</script>

<Modal {isOpen} title="Export public records" {onClose}>
  <div class="grid gap-3 text-sm wrap-anywhere">
    {#if did}
      <p class="font-medium">@{$currentAccount?.handle}</p>
      <p>This .car archive contains your current public records. It excludes media files,
        private Spaces and account settings.</p>
      <p role="status">
        {#if download}
          Your file is ready. Save it before closing this window.
        {:else if loading}
          Preparing your file… Closing this window cancels the transfer.
        {:else if !failed}
          Large repositories may take a while to prepare.
        {/if}
      </p>
      {#if failed}
        <p role="alert" class="font-medium">Couldn’t load the repository. Check your connection and try again.</p>
      {/if}
    {:else}
      <p>Public records can only be exported for an active account with a repository identifier.</p>
    {/if}
  </div>
  <div class="modal-action mt-6 flex-wrap">
    <button type="button" class="btn btn-ghost" onclick={onClose}>{loading ? 'Cancel' : 'Close'}</button>
    {#if did && download}
      <a bind:this={save} class="btn btn-primary" href={download} download={`${$currentAccount?.handle || 'swan'}.car`}>
        Save .car file
      </a>
    {:else if did}
      <button bind:this={prepare} type="button" class="btn btn-primary" aria-disabled={loading} onclick={prepareFile}>
        {loading ? 'Preparing…' : failed ? 'Try again' : 'Prepare file'}
      </button>
    {/if}
  </div>
</Modal>

<style>
  .btn {
    min-height: 2.75rem;
  }
</style>
