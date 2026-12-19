(() => {
  'use strict';

  const SAFE = new Set(['GET', 'HEAD', 'OPTIONS']);

  function csrfToken() {
    const hit = document.cookie.split(';').map((c) => c.trim()).find((c) => c.startsWith('symbiote_csrf='));
    return hit ? decodeURIComponent(hit.slice('symbiote_csrf='.length)) : '';
  }

  function sameOrigin(url) {
    try { return new URL(url, window.location.href).origin === window.location.origin; } catch { return false; }
  }

  const nativeFetch = window.fetch.bind(window);
  window.fetch = (input, init = {}) => {
    const isRequest = typeof Request !== 'undefined' && input instanceof Request;
    const url = isRequest ? input.url : String(input);
    const method = String(init.method || (isRequest ? input.method : 'GET')).toUpperCase();
    const token = csrfToken();
    if (SAFE.has(method) || !token || !sameOrigin(url)) return nativeFetch(input, init);
    const headers = new Headers(init.headers || (isRequest ? input.headers : undefined));
    if (!headers.has('X-CSRF-Token')) headers.set('X-CSRF-Token', token);
    return nativeFetch(input, { ...init, headers });
  };
  window.symbioteCsrfToken = csrfToken;

  async function apiFetch(path, options = {}) {
    const headers = { 'Content-Type': 'application/json', ...(options.headers || {}) };
    const res = await fetch(path, {
      credentials: 'include',
      ...options,
      headers,
    });
    let data = {};
    const text = await res.text();
    if (text) {
      try { data = JSON.parse(text); } catch { data = { error: text }; }
    }
    if (!res.ok) {
      const err = new Error(data.error || data.message || `HTTP ${res.status}`);
      err.status = res.status;
      err.data = data;
      if (!options.silent && window.GT?.handleApiError) {
        window.GT.handleApiError(err, options.context);
      }
      throw err;
    }
    return data;
  }

  window.apiFetch = apiFetch;
})();
