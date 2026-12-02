(() => {
  'use strict';
  const root = new URL('./', location.href);
  const form = document.getElementById('unlock');
  const field = document.getElementById('passcode');
  const status = document.getElementById('access-message');
  const sharePattern = /^[A-Za-z0-9_-]{43}$/;
  const fragment = new URLSearchParams(location.hash.slice(1));
  const linkKey = fragment.get('access') || history.state?.onboardingAccess;
  let session = null;

  window.addEventListener('hashchange', () => {
    const next = new URLSearchParams(location.hash.slice(1)).get('access');
    if (next && sharePattern.test(next) && next !== linkKey) location.reload();
  });
  if (!sharePattern.test(linkKey || '')) {
    form.hidden = true;
    status.textContent = 'Open the full team link you received to enter the site.';
    return;
  }
  if (!crypto.subtle || !('serviceWorker' in navigator)) {
    form.hidden = true;
    status.textContent = 'Open this link in Safari, Chrome, Edge, or Firefox to enter the site.';
    return;
  }
  const shareURL = root.href + '#access=' + linkKey;
  const initialRoute = fragment.has('access') ? '' : location.hash;
  function lock() {
    session = null;
    history.replaceState(null, '', shareURL);
    location.reload();
  }
  function keepRoute() {
    if (session) history.replaceState({...history.state, onboardingAccess:linkKey}, '');
  }
  function fromBase64(value) {
    return Uint8Array.from(atob(value.replace(/-/g,'+').replace(/_/g,'/')), char => char.charCodeAt(0));
  }
  async function openCatalog(pin) {
    const response = await fetch(new URL('bundle.json',root), {cache:'no-store', credentials:'omit'});
    if (!response.ok) throw new Error('The site could not load. Try again.');
    const bundle = await response.json();
    const encodedPin = new TextEncoder().encode(pin);
    const material = new Uint8Array(32 + encodedPin.length);
    material.set(fromBase64(linkKey));
    material.set(encodedPin,32);
    const baseKey = await crypto.subtle.importKey('raw',material,'PBKDF2',false,['deriveKey']);
    const key = await crypto.subtle.deriveKey({name:'PBKDF2',hash:'SHA-256',salt:fromBase64(bundle.salt),iterations:bundle.iterations},baseKey,{name:'AES-GCM',length:256},false,['decrypt']);
    const sealed = fromBase64(bundle.manifest);
    let clear;
    try {
      clear = await crypto.subtle.decrypt({name:'AES-GCM',iv:sealed.subarray(0,12)},key,sealed.subarray(12));
    } catch { throw new Error('That passcode and team link didn’t match. Try again.'); }
    const catalog = JSON.parse(new TextDecoder().decode(clear));
    return {key, catalog, ticket:crypto.randomUUID().replaceAll('-',''), expires:Date.now()+8*60*60*1000};
  }
  navigator.serviceWorker.addEventListener('message', event => {
    if (event.data?.type !== 'onboarding-file' || !event.ports[0] ||
        event.source?.scriptURL !== new URL('protected-files.js',root).href) return;
    const {ticket,name} = event.data;
    const allowed = session && ticket === session.ticket && Date.now()<session.expires && Object.hasOwn(session.catalog.files,name);
    event.ports[0].postMessage(allowed ? {key:session.key,file:session.catalog.files[name],chunkSize:session.catalog.chunkSize} : null);
  });
  async function controlPage() {
    await navigator.serviceWorker.register(new URL('protected-files.js',root),{scope:root.href});
    await navigator.serviceWorker.ready;
    if (navigator.serviceWorker.controller?.scriptURL === new URL('protected-files.js',root).href) return;
    await new Promise((resolve,reject) => {
      const check = () => {
        if (navigator.serviceWorker.controller?.scriptURL === new URL('protected-files.js',root).href) {
          clearTimeout(timer); navigator.serviceWorker.removeEventListener('controllerchange',check); resolve();
        }
      };
      const timer = setTimeout(() => { navigator.serviceWorker.removeEventListener('controllerchange',check); reject(new Error('Reload this page and enter the passcode again.')); },10000);
      navigator.serviceWorker.addEventListener('controllerchange',check);
      check();
    });
  }
  function loadScript(src) {
    return new Promise((resolve,reject) => {
      const node = document.createElement('script');
      node.src=src; node.onload=resolve; node.onerror=()=>reject(new Error('The lessons could not load. Reload to retry.'));
      document.head.append(node);
    });
  }
  async function showSite() {
    const base = new URL('view/'+session.ticket+'/',root);
    const response = await fetch(new URL('curriculum.html',base));
    if (!response.ok) throw new Error('The lessons could not load. Reload to retry.');
    const layout = document.implementation.createHTMLDocument('');
    layout.documentElement.innerHTML = await response.text();
    for (const node of layout.body.querySelectorAll('[src],[poster],[data-loop],a[download]')) {
      for (const attr of ['src','poster','data-loop','href']) {
        const value = node.getAttribute(attr);
        if (value && Object.hasOwn(session.catalog.files,value.split('?')[0])) node.setAttribute(attr,new URL(value,base).href);
      }
    }
    const styles = layout.head.querySelector('link[rel="stylesheet"]');
    const css = document.createElement('link');
    css.rel='stylesheet'; css.href=new URL(styles.getAttribute('href'),base).href;
    await new Promise((resolve,reject) => {
      css.onload=resolve; css.onerror=()=>reject(new Error('The site styles could not load.'));
      document.head.append(css);
    });
    field.value='';
    document.title=layout.title;
    document.querySelector('link[href="access.css"]')?.remove();
    document.body.replaceWith(document.importNode(layout.body,true));
    history.replaceState({onboardingAccess:linkKey},'',root.href+initialRoute);
    window.addEventListener('hashchange',keepRoute);
    window.addEventListener('pagehide',keepRoute);
    window.onboardingWeb = {mediaBase:base.href, lock, copyLink:()=>navigator.clipboard.writeText(shareURL)};
    for (const script of layout.head.querySelectorAll('script[src]')) await loadScript(new URL(script.getAttribute('src'),base).href);
    document.addEventListener('click', async event => {
      const link = event.target.closest?.('a[download]');
      if (!link || !link.href.startsWith(base.href)) return;
      event.preventDefault();
      if (link.getAttribute('aria-busy')==='true') return;
      link.setAttribute('aria-busy','true');
      const label=link.textContent;
      link.textContent='Preparing download…';
      try {
        const result=await fetch(link.href);
        if (!result.ok) throw new Error();
        const objectURL=URL.createObjectURL(await result.blob());
        const download=document.createElement('a');
        download.download=link.download; download.href=objectURL; download.click();
        setTimeout(()=>URL.revokeObjectURL(objectURL),60000);
        link.textContent=label;
      } catch { link.textContent='Retry download'; }
      finally { link.removeAttribute('aria-busy'); }
    });
    setTimeout(lock,Math.max(0,session.expires-Date.now()));
  }
  form.addEventListener('submit', async event => {
    event.preventDefault();
    const button=form.querySelector('button');
    button.disabled=true; status.textContent='Unlocking…';
    try {
      const unlocked=await openCatalog(field.value.trim());
      await controlPage();
      session=unlocked;
      status.textContent='Opening the lessons…';
      await showSite();
    } catch (error) {
      if (!form.isConnected) {
        session=null;
        const note=document.createElement('p'); note.textContent='The lessons could not load. Reload this page to try again.';
        document.body.replaceChildren(note);
      } else {
        session=null; status.textContent=error.message || 'Unable to open the site. Try again.'; field.select();
      }
    } finally {button.disabled=false;}
  });
})();
