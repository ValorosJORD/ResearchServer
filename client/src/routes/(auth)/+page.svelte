<script lang="ts">
  import { goto } from '$app/navigation';
  import { api } from '$lib/api';
  import { auth } from '$lib/auth.svelte';
  import { toast } from '$lib/toast.svelte';

  let email = $state('');
  let password = $state('');
  let submitting = $state(false);

  async function handleSubmit(event: Event): Promise<void> {
    event.preventDefault();
    submitting = true;

    const result = await api.post<string>('/login', { email, password });

    submitting = false;

    if (result.status === 400) {
      toast.error('Email must be valid format and password must be at least 8 characters');
      return;
    }

    if (result.status === 403) {
      if (result.data == `Bad Email`) {
        toast.error('Try new email.');
      } else if (result.data == `Bad Password`) {
        toast.error('Try new password.');
      }
      return;
    }

    if (!result.ok) {
      toast.error('Something went wrong');
      return;
    }

    await auth.refresh();

    toast.show(`${auth.user?.email} logged in.`);
    goto('/projects');
  }
</script>

<svelte:head>
  <title>Android Malware Research Platform</title>
  <meta
    name="description"
    content="An experimental research platform for machine learning-based Android malware detection and analysis."
  />
</svelte:head>

<div class="front">
  <section class="intro">
    <p class="eyebrow">Cybersecurity &amp; Machine Learning Research</p>
    <h1>Android Malware Research Platform</h1>
    <p class="description">
      An experimental research platform for machine learning-based Android malware detection and
      analysis.
    </p>
  </section>

  <article>
    <h2>Log In</h2>

    <form onsubmit={handleSubmit}>
      <label>
        Email
        <input type="email" bind:value={email} autocomplete="email" required />
      </label>

      <label>
        Password
        <input type="password" bind:value={password} autocomplete="current-password" required />
      </label>

      <button type="submit" disabled={submitting}>
        {submitting ? 'Logging in...' : 'Log In'}
      </button>
    </form>
  </article>
</div>

<style>
  /* Background override, only on pages containing .front */
  :global(html:has(.front)) {
    background-color: color-mix(in srgb, var(--pico-primary) 6%, var(--pico-background-color));
  }

  :global(body:has(.front)) {
    background: transparent;
  }

  .front {
    /* Matches the 2rem top and bottom padding on main.container */
    --page-chrome: 4rem;

    /* Backdrop strength: raise or lower the percentages */
    --grid-line: color-mix(in srgb, var(--pico-color) 8%, transparent);
    --grid-dot: color-mix(in srgb, var(--pico-primary) 50%, transparent);
    --glow: color-mix(in srgb, var(--pico-primary) 18%, transparent);

    display: grid;
    gap: 1.5rem;
    align-items: center;
    align-content: center;
    min-height: calc(100svh - var(--page-chrome));
  }

  /* Backdrop: dots, vertical lines, horizontal lines, glow */
  .front::before {
    content: '';
    position: fixed;
    inset: 0;
    z-index: -1;
    pointer-events: none;
    background-image:
      radial-gradient(circle, var(--grid-dot) 3px, transparent 4px),
      linear-gradient(to right, var(--grid-line) 1px, transparent 1px),
      linear-gradient(to bottom, var(--grid-line) 1px, transparent 1px),
      radial-gradient(ellipse at center, var(--glow), transparent 65%);
    background-size:
      144px 144px,
      48px 48px,
      48px 48px,
      100% 100%;
    background-position:
      72px 72px,
      0 0,
      0 0,
      0 0;
    /* Pico sets no-repeat on everything, so tiling must be turned back on */
    background-repeat: repeat;
    -webkit-mask-image: radial-gradient(ellipse at center, black 50%, rgb(0 0 0 / 0.4) 100%);
    mask-image: radial-gradient(ellipse at center, black 50%, rgb(0 0 0 / 0.4) 100%);
  }

  .intro {
    --backdrop: color-mix(in srgb, var(--pico-background-color) 60%, transparent);

    max-width: 30rem;
    text-align: center;
    background-color: var(--backdrop);
    border-radius: 1rem;
    box-shadow: 0 0 1rem 2rem var(--backdrop);
  }

  .eyebrow {
    margin-bottom: 0.25rem;
    color: var(--pico-primary);
    font-size: 0.8rem;
    font-weight: 600;
    letter-spacing: 0.08em;
    text-transform: uppercase;
  }

  h1 {
    margin-bottom: 0.5rem;
    font-size: clamp(1.5rem, 4vw, 2.75rem);
  }

  .description {
    margin-bottom: 0;
    color: var(--pico-muted-color);
  }

  article {
    margin: 0;
    --pico-block-spacing-vertical: 1rem;
    --pico-form-element-spacing-vertical: 0.5rem;
  }

  h2 {
    margin-bottom: 0.75rem;
    font-size: 1.25rem;
  }

  form,
  button {
    margin-bottom: 0;
  }

  @media (min-width: 768px) {
    .front {
      grid-template-columns: 3fr 2fr;
      gap: 3rem;
    }

    .intro {
      text-align: left;
      margin-left: 2rem;
    }

    .description {
      font-size: 1.125rem;
    }
  }
</style>
