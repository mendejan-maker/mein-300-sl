// Schloss der oeffentlichen Webseite. Wird unveraendert an vier Stellen benutzt: Passwortseite (index.html), Service Worker (sw.js), Seite zum Festlegen des Passworts (passwort.html) und beim Bauen (bauen.js, Node).
// So haengt alles zusammen (nur Bausteine, die jeder Browser mitbringt, WebCrypto):
//   Passwort -> PBKDF2-SHA-256 (RUNDEN Mal, zufaelliges Salz) -> AES-256-GCM oeffnet den geheimen Teil eines Schluesselpaars (P-256).
//   Der offene Teil genuegt zum Verschliessen. Darum braucht es das Passwort beim Bauen einer neuen Fassung nicht, und es steht nirgends.
//   Je Fassung: neues Wegwerfpaar -> ECDH -> HKDF -> ein neuer Inhaltsschluessel (AES-256-GCM). Damit ist jede Datei in Stuecken verschluesselt.
(g => {
  const S = g.crypto.subtle, zahl = n => g.crypto.getRandomValues(new Uint8Array(n)), text = s => new TextEncoder().encode(s), EC = { name: 'ECDH', namedCurve: 'P-256' };
  const T = { RUNDEN: 10000000, STUECK: 262144 }, VOLL = T.STUECK + 28;                      // 10 Millionen Runden: rund eine Sekunde warten, dafuer dauert auch jedes Ausprobieren so lange. Das Passwort darf kurz sein.
                                                                                              // 28: 12 Byte Zufall davor, 16 Byte Pruefsumme danach
  const zusammen = (...l) => { const a = new Uint8Array(l.reduce((n, x) => n + x.length, 0)); let i = 0; for (const x of l) { a.set(x, i); i += x.length; } return a; };
  T.b64 = a => { let s = ''; for (let i = 0; i < a.length; i += 32768) s += String.fromCharCode(...a.subarray(i, i + 32768)); return btoa(s).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, ''); };
  T.vonB64 = s => Uint8Array.from(atob(s.replace(/-/g, '+').replace(/_/g, '/')), c => c.charCodeAt(0));

  /* ---- Schloss: 146 Byte, dazu 4 Byte Pruefsumme gegen Kopierfehler. Enthaelt nichts Geheimes. ---- */
  // Aufbau: Fassung 1 | Runden 4 | Salz 16 | offener Teil 65 | Zufall 12 | geheimer Teil, verschluesselt 48
  T.sauber = p => p.normalize('NFKC').trim();
  const ausPasswort = async (p, salz, runden, wozu) => S.deriveKey({ name: 'PBKDF2', hash: 'SHA-256', salt: salz, iterations: runden }, await S.importKey('raw', text(T.sauber(p)), 'PBKDF2', false, ['deriveKey']), { name: 'AES-GCM', length: 256 }, false, [wozu]);
  T.neuesSchloss = async (passwort, runden = T.RUNDEN) => {
    const paar = await S.generateKey(EC, true, ['deriveBits']), j = await S.exportKey('jwk', paar.privateKey), offen = zusammen([4], T.vonB64(j.x), T.vonB64(j.y)), salz = zahl(16), iv = zahl(12);
    const kopf = zusammen([1], new Uint8Array([runden >>> 24, runden >>> 16, runden >>> 8, runden]), salz, offen), d = new Uint8Array(await S.encrypt({ name: 'AES-GCM', iv, additionalData: kopf }, await ausPasswort(passwort, salz, runden, 'encrypt'), T.vonB64(j.d)));
    const a = zusammen(kopf, iv, d), code = 'SL1.' + T.b64(zusammen(a, new Uint8Array(await S.digest('SHA-256', a)).subarray(0, 4)));
    await T.oeffne(await T.lies(code), passwort); return code;                                // gleich selbst ausprobieren, sonst merkt es erst die Webseite
  };
  T.lies = async code => {
    const m = /SL1\.([\w-]{200})(?![\w-])/.exec(code.replace(/\s+/g, '')); if (!m) throw new Error('Kein gültiger Code');
    const a = T.vonB64(m[1]), s = new Uint8Array(await S.digest('SHA-256', a.subarray(0, 146))); if (a.length !== 150 || a[0] !== 1 || [0, 1, 2, 3].some(i => a[146 + i] !== s[i])) throw new Error('Der Code ist beschädigt');
    return { code: m[0], kopf: a.slice(0, 86), runden: a[1] * 16777216 + (a[2] << 16) + (a[3] << 8) + a[4], salz: a.slice(5, 21), offen: a.slice(21, 86), iv: a.slice(86, 98), geheim: a.slice(98, 146) };
  };
  // Falsches Passwort: wirft 'falsch'. Sonst der geheime Teil, aus dem Browser nicht mehr auslesbar.
  T.oeffne = async (s, passwort) => {
    const k = await ausPasswort(passwort, s.salz, s.runden, 'decrypt'); let d; try { d = new Uint8Array(await S.decrypt({ name: 'AES-GCM', iv: s.iv, additionalData: s.kopf }, k, s.geheim)); } catch { throw new Error('falsch'); }
    return S.importKey('jwk', { kty: 'EC', crv: 'P-256', d: T.b64(d), x: T.b64(s.offen.subarray(1, 33)), y: T.b64(s.offen.subarray(33)) }, EC, false, ['deriveBits']);
  };

  /* ---- Inhaltsschluessel einer Fassung ---- */
  const inhalt = async (geheim, offen, wegwerf, schloss, wozu) => { const b = await S.deriveBits({ name: 'ECDH', public: await S.importKey('raw', offen, EC, false, []) }, geheim, 256); return S.deriveKey({ name: 'HKDF', hash: 'SHA-256', salt: zusammen(wegwerf, schloss), info: text('mein-300-sl inhalt 1') }, await S.importKey('raw', b, 'HKDF', false, ['deriveKey']), { name: 'AES-GCM', length: 256 }, false, wozu); };
  T.zumLesen = (geheim, s, wegwerf) => inhalt(geheim, wegwerf, wegwerf, s.offen, ['decrypt']);
  T.zumBauen = async s => { const w = await S.generateKey(EC, true, ['deriveBits']), offen = new Uint8Array(await S.exportKey('raw', w.publicKey)); return { wegwerf: offen, schluessel: await inhalt(w.privateKey, s.offen, offen, s.offen, ['encrypt', 'decrypt']) }; };

  /* ---- Dateien: Stuecke zu 256 KB, damit grosse Dateien beim Laden laufend entschluesselt werden und der Ladebalken stimmt. Name, Nummer und «letztes» sind mit gesichert, vertauscht oder gekuerzt faellt auf. ---- */
  const siegel = (name, i, letztes) => text(`${name}:${i}:${letztes ? 1 : 0}`);
  T.verschluessele = async (k, name, a) => { const l = [], n = Math.max(1, Math.ceil(a.length / T.STUECK)); for (let i = 0; i < n; i++) { const iv = zahl(12); l.push(iv, new Uint8Array(await S.encrypt({ name: 'AES-GCM', iv, additionalData: siegel(name, i, i === n - 1) }, k, a.subarray(i * T.STUECK, (i + 1) * T.STUECK)))); } return zusammen(...l); };
  T.entschluessele = (k, name, strom, gepackt) => {
    const leser = strom.getReader(); let teile = [], n = 0, i = 0, ende = false;
    const nimm = m => { const a = new Uint8Array(m); let j = 0; while (j < m) { const x = teile[0], z = Math.min(x.length, m - j); a.set(x.subarray(0, z), j); j += z; if (z === x.length) teile.shift(); else teile[0] = x.subarray(z); } n -= m; return a; };
    const klar = new ReadableStream({
      async pull(c) {
        try {
          while (!ende && n <= VOLL) { const { done, value } = await leser.read(); if (done) ende = true; else { teile.push(value); n += value.length; } }
          const a = nimm(Math.min(n, VOLL)), letztes = ende && !n; c.enqueue(new Uint8Array(await S.decrypt({ name: 'AES-GCM', iv: a.subarray(0, 12), additionalData: siegel(name, i++, letztes) }, k, a.subarray(12)))); if (letztes) c.close();
        } catch (e) { c.error(e); leser.cancel().catch(() => { }); }
      }, cancel(e) { return leser.cancel(e); }
    });
    return gepackt ? klar.pipeThrough(new DecompressionStream('gzip')) : klar;
  };
  T.ganz = async strom => new Uint8Array(await new Response(strom).arrayBuffer());

  /* ---- Gemerkter Schluessel auf dem Geraet. Gemerkt wird nicht das Passwort, sondern der geoeffnete geheime Teil, den der Browser nicht herausgibt. ---- */
  const db = (art, f) => new Promise((gut, weg) => { const o = g.indexedDB.open('tresor', 1); o.onupgradeneeded = () => o.result.createObjectStore('s'); o.onerror = () => weg(o.error); o.onblocked = () => weg(new Error('Speicher belegt')); o.onsuccess = () => { const d = o.result, t = d.transaction('s', art), a = f(t.objectStore('s')); t.oncomplete = () => { d.close(); gut(a.result); }; t.onerror = t.onabort = () => { d.close(); weg(t.error); }; }; });
  T.merke = (geheim, dauer) => db('readwrite', s => s.put({ geheim, dauer }, 'schluessel'));
  T.gemerkt = () => db('readonly', s => s.get('schluessel'));
  T.vergiss = () => db('readwrite', s => s.delete('schluessel'));
  g.Tresor = T; if (typeof module === 'object' && module.exports) module.exports = T;
})(globalThis);
