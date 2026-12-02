'use strict';
const scope = new URL(self.registration.scope);
const virtualPrefix = scope.pathname + 'view/';
self.addEventListener('install', event => event.waitUntil(self.skipWaiting()));
self.addEventListener('activate', event => event.waitUntil(self.clients.claim()));

function ask(windowClient, ticket, name) {
  return new Promise(resolve => {
    const channel = new MessageChannel();
    const finish = value => { clearTimeout(timer); channel.port1.close(); resolve(value); };
    const timer = setTimeout(() => finish(null), 4000);
    channel.port1.onmessage = event => finish(event.data);
    windowClient.postMessage({type:'onboarding-file', ticket, name}, [channel.port2]);
  });
}
async function authorize(event, ticket, name) {
  const originator = event.clientId && await self.clients.get(event.clientId);
  if (originator) return ask(originator, ticket, name);
  // Some browsers omit the originating client for media range requests.
  const windows = await self.clients.matchAll({type:'window'});
  const replies = await Promise.all(windows.filter(client => client.url.startsWith(scope.href)).map(client => ask(client, ticket, name)));
  return replies.find(Boolean);
}
function byteRange(header, size) {
  if (!header) return {start:0, end:size-1, partial:false};
  const match = /^bytes=(\d*)-(\d*)$/.exec(header);
  if (!match || (!match[1] && !match[2])) return null;
  const start = match[1] ? Number(match[1]) : Math.max(0, size - Number(match[2]));
  const end = match[1] && match[2] ? Math.min(size-1, Number(match[2])) : size-1;
  if (!Number.isSafeInteger(start) || !Number.isSafeInteger(end) || start > end) return null;
  return {start,end,partial:true};
}
async function respond(event, route) {
  const request = event.request;
  const divider = route.indexOf('/');
  if (divider !== 32 || request.mode === 'navigate' || !['GET','HEAD'].includes(request.method)) return new Response(null,{status:403});
  const name = route.slice(divider + 1);
  const granted = await authorize(event, route.slice(0,divider), name);
  if (!granted) return new Response(null,{status:403,headers:{'Cache-Control':'no-store'}});
  const {key,file,chunkSize} = granted;
  const range = byteRange(request.headers.get('Range'), file.size);
  if (!range) return new Response(null,{status:416,headers:{'Content-Range':'bytes */'+file.size}});
  const {start,end,partial} = range;
  const headers = new Headers({'Content-Type':file.type, 'Content-Length':String(end-start+1), 'Accept-Ranges':'bytes',
    'Cache-Control':'private, no-store', 'X-Content-Type-Options':'nosniff', 'Referrer-Policy':'no-referrer'});
  if (partial) headers.set('Content-Range','bytes '+start+'-'+end+'/'+file.size);
  const opts = {status:partial?206:200,headers};
  if (request.method==='HEAD' || !file.size) return new Response(null,opts);
  let index = Math.floor(start/chunkSize);
  const last = Math.floor(end/chunkSize);
  const abort = new AbortController();
  const stream = new ReadableStream({
    async pull(controller) {
      const offset = index*chunkSize;
      const url = new URL('content/'+file.chunks[index]+'.bin',scope);
      const response = await fetch(url,{signal:abort.signal, credentials:'omit', referrerPolicy:'no-referrer'});
      if (!response.ok) throw new Error('Encrypted file unavailable.');
      const bytes = new Uint8Array(await response.arrayBuffer());
      const clear = new Uint8Array(await crypto.subtle.decrypt({name:'AES-GCM',iv:bytes.subarray(0,12)},key,bytes.subarray(12)));
      controller.enqueue(clear.subarray(Math.max(0,start-offset), Math.min(clear.length,end-offset+1)));
      if (++index > last) controller.close();
    },
    cancel() { abort.abort(); }
  });
  return new Response(stream,opts);
}
self.addEventListener('fetch', event => {
  const url = new URL(event.request.url);
  if (url.origin===scope.origin && url.pathname.startsWith(virtualPrefix)) {
    event.respondWith(respond(event, url.pathname.slice(virtualPrefix.length)));
  }
});
