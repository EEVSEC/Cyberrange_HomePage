(async () => {
  'use strict';
  const script = document.currentScript;
  const header = document.getElementById('siteHeader');
  const price = document.getElementById('individual-price');
  if (!header || !script) return;
  // Hide region-dependent numbers until we know the visitor's country, so India never flashes the USD offer.
  document.documentElement.classList.add('promo-pending');

  const banner = document.createElement('a');
  banner.className = 'promo-banner';
  banner.href = new URL('../pricing#rootaccess', script.src).href;
  banner.innerHTML = `
    <span class="promo-banner__intro">
      <strong class="promo-title">New Year <em>Sale</em></strong>
      <span class="promo-banner__saving"><span data-promo="discount">25%</span> off<span class="promo-banner__product"> CyberRange</span></span>
    </span>
    <span class="promo-banner__details">
      <span>Use code <code>ROOTACCESS</code></span>
      <span class="promo-banner__action">View offer
        <svg width="18" height="12" viewBox="0 0 18 12" fill="none" stroke="currentColor" stroke-width="1.25" aria-hidden="true">
          <path d="M0 6h17m-5-5 5 5-5 5"/>
        </svg></span>
    </span>`;
  header.before(banner);

  // Let the strip scroll away while the shared navbar stays fixed.
  const positionHeader = () => {
    header.style.top = `${Math.max(0, banner.offsetHeight - window.scrollY)}px`;
  };
  positionHeader();
  window.addEventListener('scroll', positionHeader, { passive: true });
  window.addEventListener('resize', positionHeader);
  if ('ResizeObserver' in window) new ResizeObserver(positionHeader).observe(banner);

  const copy = document.querySelector('.promo-offer__copy');
  if (copy) {
    const code = copy.querySelector('code');
    const status = copy.querySelector('[role="status"]');
    let reset;
    copy.addEventListener('click', async () => {
      clearTimeout(reset);
      try {
        await navigator.clipboard.writeText(code.textContent);
        status.textContent = 'Copied';
      } catch {
        const range = document.createRange();
        range.selectNodeContents(code);
        const selection = window.getSelection();
        selection.removeAllRanges();
        selection.addRange(range);
        status.textContent = '';
        return;
      }
      reset = setTimeout(() => { status.textContent = ''; }, 2500);
    });
  }

  window.crIndividualPrice = (async () => {
    const controller = new AbortController();
    const timeout = window.setTimeout(() => controller.abort(), 3000);
    try {
      const response = await fetch('/cdn-cgi/trace', {
        cache: 'no-store',
        credentials: 'omit',
        redirect: 'error',
        signal: controller.signal,
      });
      if (response.ok && response.headers.get('content-type')?.startsWith('text/plain') &&
          /^loc=IN\r?$/m.test(await response.text())) return '₹1599';
    } catch {
      // Fall back to USD if country detection is unavailable.
    } finally {
      window.clearTimeout(timeout);
    }
    return '$20';
  })();

  const regularPrice = await window.crIndividualPrice;
  if (price) price.textContent = regularPrice;
  if (regularPrice === '₹1599') {
    document.querySelectorAll('[data-promo="discount"]').forEach(el => { el.textContent = '50%'; });
    document.querySelectorAll('[data-promo="price"]').forEach(el => { el.textContent = '₹799'; });
  }
  document.documentElement.classList.remove('promo-pending');
})();
