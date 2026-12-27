<script lang="ts">
  import type { NavigationSection } from '$lib/stores/portal';

  let { section }: { section: NavigationSection } = $props();

  const paths: Record<NavigationSection, string> = {
    overview: 'M3 3h7v7H3zM14 3h7v7h-7zM3 14h7v7H3zM14 14h7v7h-7z',
    profile: 'M16 7a4 4 0 1 1-8 0 4 4 0 1 1 8 0ZM4 21a8 7 0 0 1 16 0',
    security: 'M12 2 4 5v6q0 7 8 11 8-4 8-11V5zM9 12l2 2 4-5',
    recovery: 'M21 12a9 9 0 1 1-18 0 9 9 0 1 1 18 0ZM16 12a4 4 0 1 1-8 0 4 4 0 1 1 8 0ZM5.6 5.6 9 9m6 6 3.4 3.4M5.6 18.4 9 15m6-6 3.4-3.4',
    sessions: 'M11 16H3V4h15v4M6 20h5m-3 0v-4m6-5h7v10h-7z',
    apps: 'M9 15l6-6M8 10l-3 3a4.2 4.2 0 0 0 6 6l3-3m2-2 3-3a4.2 4.2 0 0 0-6-6l-3 3',
    passwords: 'M14 11a6 6 0 1 0-3-3L3 16v5h5v-3h3v-3zM17 7h.1',
    export: 'M12 3v12m-5-5 5 5 5-5M4 16v5h16v-5',
    lifecycle: 'M12 2v9M7 5a9 9 0 1 0 10 0'
  };
</script>

<svg width="19" height="19" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.7" stroke-linejoin="round" stroke-linecap="round" aria-hidden="true">
  <path d={paths[section]} />
</svg>
