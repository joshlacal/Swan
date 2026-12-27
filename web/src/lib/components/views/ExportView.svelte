<script lang="ts">
  import { modals } from '$lib/stores/modals';
  import { currentAccount } from '$lib/stores/portal';
</script>

<div class="grid gap-5">
  <section class="card border border-base-300 bg-base-100" aria-labelledby="repository-heading">
    <div class="card-body gap-4">
      <div>
        <h2 id="repository-heading" class="text-lg font-semibold">Public repository</h2>
        {#if $currentAccount?.handle}
          <p class="text-primary font-medium">@{$currentAccount.handle}</p>
        {/if}
      </div>
      <p>Save your current public records, including posts, likes and follows, in a single .car file.</p>
      <div class="rounded-box bg-base-200 p-4">
        <h3 class="font-semibold">What stays out of the file</h3>
        <p class="mt-1">Records can reference photos and videos, but the media files are separate.
          Private Spaces, sign-in details and account settings are also excluded.</p>
      </div>
      <button type="button" class="btn btn-primary sm:self-start" onclick={() => modals.open('export')}>
        Export public records
      </button>
    </div>
  </section>

  <section class="px-1" aria-labelledby="migration-heading">
    <h2 id="migration-heading" class="font-semibold">Moving to another server?</h2>
    <p class="mt-1 text-sm text-base-content/80">
      Downloading records leaves your account here. Follow your new server’s migration instructions
      to transfer media and move your identity. Keep your current account active until the move is complete.
    </p>
  </section>
</div>
