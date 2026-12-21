// Bina data.json (data berkunci) daripada senarai peserta.
// Guna: node alat/bina-data.js peserta.csv
// CSV: NAMA,NO KP   (fail ini JANGAN dimuat naik ke GitHub)
const fs = require('fs');
const { webcrypto } = require('crypto');
const subtle = webcrypto.subtle, getRandomValues = a => webcrypto.getRandomValues(a);

const ITER = 250000;
const enc = new TextEncoder();
const b64 = u => Buffer.from(u).toString('base64');
// Seragamkan nama: huruf besar, buang ruang berganda, AK -> ANAK, BT/BTE -> BINTI
const SINGKATAN = { AK: 'ANAK', 'AK.': 'ANAK', BT: 'BINTI', 'BT.': 'BINTI', BTE: 'BINTI' };
const seragam = n => n.toUpperCase().split(/\s+/).filter(Boolean).map(w => SINGKATAN[w] || w).join(' ');

async function kunci(kp, garam) {
  const bahan = await subtle.importKey('raw', enc.encode(kp), 'PBKDF2', false, ['deriveBits']);
  const bits = new Uint8Array(await subtle.deriveBits({ name: 'PBKDF2', hash: 'SHA-256', salt: garam, iterations: ITER }, bahan, 512));
  const key = await subtle.importKey('raw', bits.slice(0, 32), 'AES-GCM', false, ['encrypt']);
  const id = Buffer.from(await subtle.digest('SHA-256', bits.slice(32))).toString('hex').slice(0, 24);
  return { key, id };
}

(async () => {
  const fail = process.argv[2];
  if (!fail) { console.error('Guna: node alat/bina-data.js peserta.csv'); process.exit(1); }
  const baris = fs.readFileSync(fail, 'utf8').replace(/^\uFEFF/, '').trim().split(/\r?\n/).map(r => r.split(',').map(x => x.trim()));
  const h = baris[0].map(x => x.toUpperCase()), iN = h.indexOf('NAMA'), iK = h.indexOf('NO KP');
  if (iN < 0 || iK < 0) throw new Error('Lajur NAMA dan NO KP diperlukan');
  const garam = getRandomValues(new Uint8Array(16));
  const rekod = [], dilihat = new Set();
  let no = 0;
  for (const r of baris.slice(1)) {
    if (!r[iN]) continue;
    const kp = (r[iK] || '').replace(/\D/g, '');
    if (kp.length !== 12) throw new Error(`No. K/P tidak sah untuk ${r[iN]}: "${r[iK]}"`);
    if (dilihat.has(kp)) throw new Error(`No. K/P berulang: ${kp}`);
    dilihat.add(kp); no++;
    const { key, id } = await kunci(kp, garam);
    const iv = getRandomValues(new Uint8Array(12));
    const isi = JSON.stringify({ n: seragam(r[iN]), k: `${kp.slice(0, 6)}-${kp.slice(6, 8)}-${kp.slice(8)}`, s: `HHM/BKA/2026/${String(no).padStart(3, '0')}` });
    const ct = new Uint8Array(await subtle.encrypt({ name: 'AES-GCM', iv }, key, enc.encode(isi)));
    rekod.push({ id, iv: b64(iv), ct: b64(ct) });
    console.log(String(no).padStart(3, '0'), seragam(r[iN]));
  }
  rekod.sort((a, b) => a.id.localeCompare(b.id)); // susunan tidak ikut senarai asal
  fs.writeFileSync(__dirname + '/../data.json', JSON.stringify({ garam: b64(garam), iter: ITER, rekod }));
  console.log(`Siap: ${rekod.length} peserta -> data.json`);
})().catch(e => { console.error('RALAT:', e.message); process.exit(1); });
