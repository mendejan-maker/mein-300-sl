// Service Worker der Webseite: gibt der App ihre Dateien entschluesselt weiter. Die App selbst merkt davon nichts. Ohne gemerkten Schluessel tut er nichts, dann kommt die Passwortseite.
importScripts('tresor.js');
const T = self.Tresor, WURZEL = new URL('./', self.location).pathname, OFFEN = new Set(['sw.js', 'tresor.js', 'tresor.json']);
let plan = null, holt = null, frei = false;

// Verzeichnis der Fassung, die gerade online ist. null: kein Schluessel, oder das Passwort wurde inzwischen geaendert.
const hole = neu => {
  if (plan && !neu) return Promise.resolve(plan);
  return holt ??= (async () => {
    const m = await T.gemerkt(); if (!m) return plan = null;
    const r = await fetch('tresor.json', { cache: 'no-cache' }); if (!r.ok) throw new Error('Verzeichnis nicht ladbar'); const j = await r.json(); if (plan?.e === j.e) return plan;
    try { const k = await T.zumLesen(m.geheim, await T.lies(j.schloss), T.vonB64(j.e)), d = JSON.parse(new TextDecoder().decode(await T.ganz(T.entschluessele(k, 'plan', new Response(T.vonB64(j.plan)).body, true)))); return plan = { e: j.e, k, d }; }
    catch { await T.vergiss(); return plan = null; }
  })().finally(() => { holt = null; });
};

const antwort = async (e, name) => {
  let p = await hole(), d = p?.d[name]; if (!d) return fetch(e.request);
  let r = await fetch(`d/${d[0]}.bin`);
  if (r.status === 404) { p = await hole(true); d = p?.d[name]; if (!d) return new Response('', { status: 404 }); r = await fetch(`d/${d[0]}.bin`, { cache: 'reload' }); }      // inzwischen ist eine neue Fassung online
  if (!r.ok) return new Response('', { status: r.status });
  const klar = T.entschluessele(p.k, d[0], r.body, d[2]), kopf = { 'content-type': d[3], 'content-length': d[1], 'cache-control': 'no-store' };
  if (d[1] < 1e6) return new Response(await T.ganz(klar), { headers: kopf });
  let fertig; e.waitUntil(new Promise(f => { fertig = f; }));                                 // haelt den Worker wach, bis die grosse Datei durch ist. Firefox beendet ihn trotzdem 60 s nach dem letzten Ereignis, dagegen klopft die App alle 15 s an (abmelden.html)
  const l = klar.getReader(); return new Response(new ReadableStream({ async pull(c) { try { const { done, value } = await l.read(); if (done) { c.close(); fertig(); } else c.enqueue(value); } catch (x) { c.error(x); fertig(); } }, cancel(x) { fertig(); return l.cancel(x); } }), { headers: kopf });
};

const seite = async e => {
  const name = new URL(e.request.url).pathname.slice(WURZEL.length); if (name && name !== 'index.html') return fetch(e.request);
  let auf = false; try { const m = await T.gemerkt(); auf = !!m && (m.dauer || frei) && !!await hole(true); } catch { /* ohne Netz zeigt die Passwortseite, was los ist */ } frei = false;
  return auf ? antwort(e, 'index.html') : fetch(e.request);
};

self.addEventListener('install', () => self.skipWaiting());
self.addEventListener('activate', e => e.waitUntil(self.clients.claim()));
self.addEventListener('message', e => e.waitUntil((async () => {
  if (e.data === 'frei') { frei = true; if (!await T.gemerkt().catch(() => null)) return e.ports[0]?.postMessage('blind'); }      // Safari vor 18 gibt dem Worker den Schluessel nicht heraus (WebKit 183167)
  if (e.data === 'zu') { plan = null; frei = false; }
  if (e.data === 'neues Fenster' && (await self.clients.matchAll({ type: 'window', includeUncontrolled: true })).length < 2) { await T.vergiss(); plan = null; }      // ohne Merken gilt der Schluessel nur, solange noch ein Fenster offen ist
  e.ports[0]?.postMessage('gut');
})()));
self.addEventListener('fetch', e => {
  const u = new URL(e.request.url); if (u.origin !== self.location.origin || !u.pathname.startsWith(WURZEL) || e.request.method !== 'GET') return;
  if (e.request.mode === 'navigate') return e.respondWith(seite(e));
  const name = decodeURIComponent(u.pathname.slice(WURZEL.length)); if (!OFFEN.has(name) && !name.startsWith('d/')) e.respondWith(antwort(e, name));
});
