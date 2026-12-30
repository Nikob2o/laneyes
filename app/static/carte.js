/* Laneyes V6 — la carte du réseau, écran d'accueil. Données : /api/carte.
   Règle de vérité : un trait = une liaison vue par la Livebox ; des grains = un débit mesuré sur ce
   trait. Ce qui n'est pas mesuré n'est pas dessiné. La lumière d'ambiance n'a ni grain ni trait. */
"use strict";

window.Carte = (() => {
const S = (sel) => document.querySelector(sel);
const calme = matchMedia("(prefers-reduced-motion: reduce)");
const nb = (v) => v >= 10 ? Math.round(v) : v < .05 ? "0" : v.toFixed(1).replace(".", ",");

const ICONES = {
  box: '<rect x="3" y="13" width="18" height="7" rx="2"/><path d="M7 16.5h.01M11 16.5h.01M8.5 9.5a5 5 0 0 1 7 0M6 7a8.5 8.5 0 0 1 12 0"/>',
  tel: '<rect x="7" y="2.5" width="10" height="19" rx="2.5"/><path d="M11 18.5h2"/>',
  montre: '<rect x="6.5" y="6.5" width="11" height="11" rx="3.5"/><path d="M9 6.5 9.5 3h5l.5 3.5M9 17.5l.5 3.5h5l.5-3.5M12 10v2l1.5 1"/>',
  portable: '<rect x="5" y="5" width="14" height="10" rx="1.5"/><path d="M2.5 19h19"/>',
  pc: '<rect x="3" y="4" width="18" height="12" rx="2"/><path d="M9 20h6M12 16v4"/>',
  nas: '<rect x="5" y="3" width="14" height="18" rx="2.5"/><path d="M8.5 8h7M8.5 12h7M9 17h.01M12 17h.01"/>',
  pi: '<rect x="6" y="6" width="12" height="12" rx="2"/><path d="M10 10h4v4h-4zM9 3v3M15 3v3M9 18v3M15 18v3M3 9h3M3 15h3M18 9h3M18 15h3"/>',
  globe: '<circle cx="12" cy="12" r="9"/><path d="M3 12h18M12 3c3 3 3 15 0 18M12 3c-3 3-3 15 0 18"/>',
  autre: '<circle cx="12" cy="12" r="9"/><path d="M9.5 9.5a2.5 2.5 0 1 1 3.5 2.3c-.7.3-1 .8-1 1.7M12 17h.01"/>'
};
const icone = k => `<svg viewBox="0 0 24 24" aria-hidden="true">${ICONES[k]}</svg>`;

/* ---------- les données ---------- */
const CADENCE = 15000, CADENCE_SCAN = 2000;   // ms entre deux lectures de /api/carte
let D = null, APP = [], BOX = null, AUTRES = [], ESPACES = [];
const parId = new Map(), EL = new Map();
let periode = "24h", instant = 0, espace = null, filtre = null, vue = "maison", visible = false;
let signature = "", minuteurLecture = null, enLecture = false, demandeLocale = false, panne = false;

const ORDRE = ["ETH0", "ETH2", "ETH1", "ETH3", "ETH4", "wifi", "vu"];
const rang = (g) => ORDRE.includes(g) ? ORDRE.indexOf(g) : ORDRE.length - 1.5;
const groupeDe = (a) => !a.liaison ? "vu" : a.liaison.interface.startsWith("vap") ? "wifi" : a.liaison.interface;
const placeRetenue = (a) => { const i = (D.livebox.places || {})[(a.mac_address || "").toUpperCase()]; return !i ? "vu" : i.startsWith("vap") ? "wifi" : i; };
const debitPort = (i) => { const p = D.livebox.ports[i]; return p && p.rx != null && p.tx != null ? p.rx + p.tx : null; };
const libPort = (i) => i === "ETH0" ? "port 2,5G" : i.startsWith("ETH") ? "port " + i.slice(3) : "Wi-Fi";
const libBande = (a) => (a.liaison.bande || "Wi-Fi").replace("GHz", " GHz");
const teinte = (ns) => `hsl(${(165 + ESPACES.indexOf(ns) * 137.5) % 360} 80% 70%)`;
const derniere = () => D.presence.cases - 1;
const direct = () => instant === derniere();
const casesDe = (a) => D.presence.appareils[a.id] || "";
const finA = (i) => +dateUtc(D.presence.fin) - (derniere() - i) * D.presence.minutes * 60e3;
const present = (a) => direct() ? !!a.is_online : casesDe(a)[instant] === "1";
const sansScan = () => !direct() && Object.values(D.presence.appareils).every((l) => l[instant] === "-");
const existe = (a) => a.pseudo || direct() || +dateUtc(a.first_seen) <= finA(instant);
const enAlerte = (a) => direct() && a.surveille && !a.is_online && a.absences >= D.seuil_absences;

function genreDe(a, box, k3s) {
  const nom = a.nom.toLowerCase(), t = `${nom} ${a.systeme || ""} ${a.vendor || ""} ${a.mdns_modele || ""}`.toLowerCase();
  if (box) return "box";
  if (k3s || /raspberry/.test(t)) return "pi";
  if (/watch|montre/.test(t)) return "montre";
  if (/iphone|android|pixel|galaxy|t[ée]l[ée]phone/.test(t)) return "tel";
  if (/qnap|synology|\bnas\b/.test(t)) return "nas";
  if (/xps|macbook|laptop|portable/.test(t)) return "portable";
  if (/\bpc\b|windows|desktop/.test(t)) return "pc";
  return "autre";
}

/* Met à jour les objets en place : un appareil garde le sien d'une lecture à l'autre, donc sa position,
   son élément et ses animations. Rend les appareils apparus depuis la lecture précédente. */
function integrer(data) {
  const premiere = !D, etaitDirect = D ? direct() : true;
  D = data;
  const noeuds = D.cluster.disponible ? D.cluster.noeuds : [], vus = new Set(), nouveaux = [];
  if (!D.cluster.disponible) D.cluster.pods = [];
  const poser = (d) => {
    vus.add(d.id);
    let a = parId.get(d.id);
    if (!a) { a = {}; parId.set(d.id, a); if (!premiere) nouveaux.push(a); }
    const k3s = d.pseudo ? d.k3s : noeuds.find((n) => n.ips.includes(d.ip_address)), box = !d.pseudo && d.ip_address === D.passerelle;
    Object.assign(a, d, { nom: nomAffiche(d).replace(/\.(home|lan)$/, ""), k3s, box,
      liaison: D.livebox.liaisons[(d.mac_address || "").toUpperCase()],
      inconnu: !d.pseudo && !estIdentifie(d) && !(d.ip_address || "").includes(":") });
    a.genre = genreDe(a, box, k3s);
    return a;
  };
  APP = D.appareils.map(poser);
  /* Une box ou un nœud que Laneyes n'a jamais enregistré garde sa place, sans fiche. */
  if (!APP.some((a) => a.box)) APP.push(Object.assign(poser({ id: "box", pseudo: true, nom_affiche: "Livebox", nom_source: "main", is_online: true }), { box: true, genre: "box" }));
  noeuds.filter((n) => !APP.some((a) => a.k3s === n)).forEach((n) => APP.push(poser({ id: "noeud-" + n.nom, pseudo: true, k3s: n, nom_affiche: n.nom, nom_source: "k3s", is_online: true })));
  for (const id of [...parId.keys()]) if (!vus.has(id)) { parId.delete(id); EL.get(id)?.remove(); EL.delete(id); }
  BOX = APP.find((a) => a.box);
  AUTRES = APP.filter((a) => a !== BOX && !a.pseudo);
  /* La place suit la dernière liaison connue : si Home Assistant se tait, les traits s'effacent, la carte ne bouge pas. */
  AUTRES.forEach((a) => { if (a.liaison || !a.place) a.place = a.liaison ? groupeDe(a) : placeRetenue(a); });
  AUTRES.sort((a, b) => rang(a.place) - rang(b.place) || a.nom.localeCompare(b.nom) || a.id - b.id);
  const n = {};
  D.cluster.pods.forEach((p) => { n[p.namespace] = (n[p.namespace] || 0) + 1; });
  ESPACES = Object.keys(n).sort((a, b) => n[b] - n[a] || a.localeCompare(b));
  for (const a of APP) {
    let e = EL.get(a.id);
    if (!e) { e = creer(a.genre, () => window.Zoom && Zoom.ouvrir(a) ? null : a.pseudo ? null : ouvrirFiche(a.id)); EL.set(a.id, e); }
    if (e.dataset.genre !== a.genre) { e.dataset.genre = a.genre; e.querySelector(".l").innerHTML = icone(a.genre); }
  }
  if (etaitDirect || instant > derniere()) instant = derniere();
  if (vue === "cluster" && !noeuds.length) vue = "maison";
  return nouveaux;
}

async function charger() {
  if (enLecture) return;
  enLecture = true; clearTimeout(minuteurLecture);
  const demandee = periode;
  try {
    const data = await api(`/api/carte?periode=${demandee}`), premiere = !D;
    if (demandee !== periode) return;
    const nouveaux = integrer(data);
    panne = false;
    S("#carte-panne").hidden = true;
    if (D.scan.en_cours?.type === "quick") commencerBalayage();
    if (visible) {
      /* On ne repose la carte que si quelque chose a changé : ni clignotement ni focus perdu. */
      const s = JSON.stringify([vue, D.livebox, D.cluster.pods, D.presence.fin.slice(0, 15), APP.map((a) => [a.id, a.nom, a.is_online, a.statut, a.surveille, a.absences])]);
      if (s !== signature) { signature = s; reposer(!premiere); }
      if (premiere) [BOX, ...AUTRES].forEach((a, i) => entrer(a, .03 + i * .05));
      nouveaux.filter((a) => !a.pseudo).forEach((a) => { entrer(a, 0); annoncer(`Nouvel appareil : ${a.nom}`); });
    }
  } catch (e) {
    panne = true;
    S("#carte-panne").hidden = false;
    S("#carte-panne").textContent = D ? "Laneyes ne répond plus : la carte montre le dernier relevé." : "Laneyes ne répond pas. Nouvel essai dans quelques secondes.";
  } finally {
    enLecture = false;
    if (demandee !== periode) charger();
    else if (visible && !document.hidden) minuteurLecture = setTimeout(charger, D?.scan.en_cours || demandeLocale || D?.livebox.etat === "chargement" ? CADENCE_SCAN : CADENCE);
  }
}
function entrer(a, delai) {
  const e = EL.get(a.id);
  if (!e) return;
  e.style.setProperty("--e", `${delai.toFixed(2)}s`); e.classList.add("entre");
  setTimeout(() => e.classList.remove("entre"), 1200 + delai * 1000);
}

/* ---------- les appareils (HTML : au clavier et sans animation, la carte reste utilisable) ---------- */
const couche = S("#noeuds");
function creer(genre, clic) {
  const e = document.createElement(clic ? "button" : "div"); e.className = "n"; e.dataset.genre = genre;
  if (clic) { e.type = "button"; e.onclick = clic; }
  e.style.setProperty("--d", `-${(Math.random() * 6).toFixed(2)}s`);
  e.innerHTML = `<span class="l">${icone(genre)}</span><b></b><small></small>`;
  couche.append(e); return e;
}
const net = creer("globe"); net.classList.add("k"); net.hidden = true;
const depuis = (a) => ilYaPhrase(a.last_seen);
function etatDe(a) {
  const e = EL.get(a.id), la = present(a), alerte = enAlerte(a);
  e.classList.toggle("absent", !la && !alerte);
  e.classList.toggle("alerte", alerte);
  e.classList.toggle("bloque", a.statut === "bloque");
  e.classList.toggle("inconnu", a.inconnu && a.statut !== "bloque" && la);
  const sous = a.pseudo && a.box ? "" : a.statut === "bloque" ? "bloqué" : sansScan() ? "aucun scan" : alerte ? "ne répond plus" : !la ? (tel ? "" : direct() ? depuis(a) : "absent")
    : a.inconnu ? "à identifier" : vue === "cluster" && a.k3s ? `${a.k3s.pods} pods` : groupeDe(a) === "wifi" ? libBande(a) : "";
  /* Le nom donné passe devant ; celui du nœud reste lisible dessous. Bloqué et à identifier se cumulent. */
  const noeud = a.k3s && a.k3s.nom !== a.nom ? a.k3s.nom : "", aussi = a.statut === "bloque" && a.inconnu ? "à identifier" : "";
  e.classList.toggle("double", !!aussi); e.classList.toggle("dit", !!(noeud || sous));
  e.querySelector("b").textContent = a.nom;
  e.querySelector("small").innerHTML = [noeud && `<i>${esc(noeud)}</i>`, esc(sous)].filter(Boolean).join("<br>") + (aussi ? `<em>${aussi}</em>` : "");
  e.setAttribute("aria-label", [a.nom, noeud, la ? "présent" : "absent", sous, aussi].filter(Boolean).join(", "));
  const garde = !filtre || (filtre === "on" && la) || (filtre === "off" && !la) || (filtre === "id" && a.inconnu) || (filtre === "bloc" && a.statut === "bloque");
  e.classList.toggle("eteint", !garde);
}

/* ---------- géométrie ---------- */
const toile = S('#toile'), g = toile.getContext('2d'), fond = document.createElement('canvas'), f = fond.getContext('2d');
let W = 0, H = 0, tel = false, C = [0, 0], A = 1, B = 1, liens = [], etiquettes = [], P = new Map(), angles = new Map(), t0 = performance.now();
const pose = (e, p) => { e.style.setProperty('--x', p[0] + 'px'); e.style.setProperty('--y', p[1] + 'px'); };
const sur = (a, k = 1) => [C[0] + Math.cos(a) * A * k, C[1] + Math.sin(a) * B * k];
const entre = (p, q, k) => [p[0] + (q[0] - p[0]) * k, p[1] + (q[1] - p[1]) * k];
function courbe(p, q, pli = .08) { const m = entre(p, q, .5); return [p, [m[0] - (q[1] - p[1]) * pli, m[1] + (q[0] - p[0]) * pli], q]; }
const point = ([p, c, q], t) => [0, 1].map(i => (1 - t) ** 2 * p[i] + 2 * (1 - t) * t * c[i] + t * t * q[i]);
function etiquette(p, html, cls = 'liaison', clic) {
  const e = document.createElement(clic ? 'button' : 'div'); e.className = cls; e.innerHTML = html; pose(e, p);
  if (clic) { e.type = 'button'; e.onclick = clic; }
  couche.append(e); etiquettes.push(e);
}

/* positions à intervalles égaux le long de l'ellipse ; l'arc du haut est réservé à Internet */
function repartir(liste) {
  const trou = tel ? .3 : .5, unites = [], debut = -Math.PI / 2 + (tel ? .5 : .36), bout = -Math.PI / 2 + 2 * Math.PI - (tel ? .5 : .36);
  let u = 0, avant = null;
  for (const a of liste) { const gr = a.place; if (avant && gr !== avant) u += trou; unites.push([a, u]); u += 1; avant = gr; }
  if (!unites.length) return;
  const total = Math.max(u - 1, 1e-6), N = 400, long = [0];
  for (let i = 1; i <= N; i++) { const p = sur(debut + (bout - debut) * i / N), q = sur(debut + (bout - debut) * (i - 1) / N); long.push(long[i - 1] + Math.hypot(p[0] - q[0], p[1] - q[1])); }
  for (const [a, x] of unites) { const l = x / total * long[N]; let i = long.findIndex(v => v >= l - 1e-6); angles.set(a, debut + (bout - debut) * i / N); }
}

function placer() {
  if (!D || !W) return;
  const focus = document.activeElement?.classList.contains('grappe');
  etiquettes.forEach(e => e.remove()); etiquettes = []; liens = []; P.clear();
  S('#retour').hidden = vue !== 'cluster';
  S('#scene').classList.toggle('cluster', vue === 'cluster');
  net.hidden = vue === 'cluster'; EL.get(BOX.id).hidden = vue === 'cluster';
  if (vue === 'maison') placerMaison(); else placerCluster();
  APP.forEach(a => { EL.get(a.id).hidden = vue === 'cluster' ? !a.k3s : !existe(a) || (a.pseudo && !a.box); etatDe(a); });
  if (focus) S('.grappe')?.focus();
  peindreFond();
}
function placerMaison() {
  C = [W / 2, H * (tel ? .515 : .55)];
  A = W / 2 - (tel ? 43 : 90); B = Math.min(H - C[1] - 58, C[1] - (tel ? 44 : 52));
  angles.clear(); repartir(AUTRES);
  const centre = EL.get(BOX.id); centre.classList.add('centre'); P.set(BOX, C); pose(centre, C);
  const haut = [W / 2, tel ? 28 : 34];
  net.querySelector('b').textContent = 'Internet';
  net.classList.toggle('cote', tel); /* iPhone : le texte à gauche du globe, là où il y a la place */
  net.querySelector('small').textContent = D.livebox.internet.lien === false ? 'lien coupé' : direct() && D.livebox.internet.rx != null && D.livebox.internet.tx != null ? `↓ ${nb(D.livebox.internet.rx)}  ↑ ${nb(D.livebox.internet.tx ?? 0)} Mb/s` : '';
  pose(net, haut);
  liens.push({c: courbe([haut[0], haut[1] + (tel ? 22 : 62)], [C[0], C[1] - (tel ? 50 : 76)], 0), coul: '127,168,255', la: () => D.livebox.internet.lien !== false, sens: [D.livebox.internet.rx, D.livebox.internet.tx]});
  const groupes = {};
  for (const a of AUTRES) { const p = sur(angles.get(a)); P.set(a, p); pose(EL.get(a.id), p); (groupes[groupeDe(a)] ||= []).push(a); }
  const r0 = tel ? 46 : 78, serre = W < 1100; /* étiquettes courtes quand la place manque */
  for (const [cle, liste] of Object.entries(groupes)) {
    if (cle === 'vu') continue;
    const itf = liste[0].liaison.interface, wifi = cle === 'wifi', debit = debitPort(itf);
    const moy = liste.reduce((s, a) => s + angles.get(a), 0) / liste.length;
    const depart = [C[0] + Math.cos(moy) * r0, C[1] + Math.sin(moy) * r0];
    const texte = (serre ? '' : (liste.length > 1 ? 'même port 2,5G' : libPort(itf)) + (debit != null && direct() ? ' · ' : ''))
      + (wifi ? (serre ? 'Wi-Fi' : '') : debit != null && direct() ? `<b>${nb(debit)} Mb/s</b>` : serre ? libPort(itf).replace('port ', '') : '');
    const commun = {coul: wifi ? '127,168,255' : '95,242,196', onde: wifi, la: () => liste.some(present)};
    if (liste.length > 1) {
      const J = entre(C, sur(moy), tel ? .56 : .54);
      liens.push({...commun, c: courbe(depart, J, .03), sens: [debit, 0], gros: true});
      for (const a of liste) liens.push({...commun, c: courbe(J, P.get(a), .06), la: () => present(a)});
      etiquette(J, texte);
    } else {
      const c = courbe(depart, P.get(liste[0]), .07);
      liens.push({...commun, c, sens: [wifi ? null : debit, 0]});
      if (texte) etiquette(point(c, tel ? .5 : .46), texte);
    }
  }
  const pods = D.cluster.pods.length;
  if (D.cluster.disponible) etiquette([W - (tel ? 82 : 100), tel ? 14 : 36], `Cluster k3s · ${pods} pods`, 'grappe', () => { location.hash = '#/cluster'; });
  const vus = AUTRES.filter(a => !a.liaison && existe(a)).length, E = D.livebox.etat;
  S('#legende').classList.toggle('a-dire', E !== 'direct');  /* petit écran : montrée seulement s'il manque une source */
  S('#legende').innerHTML = E === 'direct'
    ? `trait : liaison vue par la Livebox · grains : débit mesuré<br>${vus} appareil${vus > 1 ? 's' : ''} sans trait : sur le réseau, liaison non vue`
    : E === 'chargement' ? 'lecture des liaisons de la Livebox…'
    : E === 'muette' ? 'Home Assistant ne répond pas : liaisons et débits inconnus' : 'Home Assistant non configuré : liaisons et débits inconnus';
}
function placerCluster() {
  const noeuds = APP.filter(a => a.k3s), chef = noeuds.find(a => a.k3s.control_plane) || noeuds[0], autres = noeuds.filter(a => a !== chef);
  C = [W / 2, H * (tel ? .43 : .46)]; A = tel ? W / 2 - 68 : Math.min(W * .3, 500); B = tel ? Math.min(H * .29, 185) : Math.min(H * .29, 230);
  EL.get(chef.id).classList.remove('centre'); P.set(chef, C); pose(EL.get(chef.id), C);
  autres.forEach((a, i) => { const p = sur(-Math.PI * 3 / 4 + i * 2 * Math.PI / autres.length); P.set(a, p); pose(EL.get(a.id), p); liens.push({c: courbe(C, p, .05), coul: '127,168,255', la: () => true}); });
  const liste = document.createElement('div'); liste.id = 'espaces';
  liste.innerHTML = ESPACES.map(n => `<button type="button" data-ns="${esc(n)}" aria-pressed="${espace === n}" style="--c:${teinte(n)}">${esc(n)}<em>${D.cluster.pods.filter(p => p.namespace === n).length}</em></button>`).join('');
  liste.onclick = e => { const b = e.target.closest('[data-ns]'); if (!b) return; espace = espace === b.dataset.ns ? null : b.dataset.ns;
    liste.querySelectorAll('button').forEach(x => x.setAttribute('aria-pressed', x.dataset.ns === espace)); animer(); };
  S('#scene').append(liste); etiquettes.push(liste);
  S('#legende').innerHTML = '';
}

/* ---------- dessin ---------- */
const trace = (x, [p, c, q]) => { x.beginPath(); x.moveTo(...p); x.quadraticCurveTo(...c, ...q); };
function anneau(x, cx, cy, rx, ry, coul, a, w = 1, de = 0, vers = 6.2832) {
  x.beginPath(); x.ellipse(cx, cy, Math.max(rx, 1), Math.max(ry, 1), 0, de, vers); x.strokeStyle = `rgba(${coul},${a})`; x.lineWidth = w; x.stroke();
}
function peindreFond() {
  const q = Math.min(devicePixelRatio || 1, 2);
  fond.width = W * q; fond.height = H * q; f.setTransform(q, 0, 0, q, 0, 0); f.clearRect(0, 0, W, H);
  const halo = f.createRadialGradient(C[0], C[1], 0, C[0], C[1], Math.max(A, B));
  halo.addColorStop(0, 'rgba(95,242,196,.10)'); halo.addColorStop(.5, 'rgba(80,160,200,.03)'); halo.addColorStop(1, 'transparent');
  f.fillStyle = halo; f.fillRect(0, 0, W, H);
  if (vue === 'maison') {
    anneau(f, C[0], C[1], A, B, '150,230,220', .13);
    anneau(f, C[0], C[1], A * .76, B * .76, '150,230,220', .06);
    const pis = AUTRES.filter(a => a.k3s && existe(a)).map(a => angles.get(a));
    if (pis.length) { /* le secteur du cluster : une bande posée sur l'anneau du réseau */
      const de = Math.min(...pis) - .1, vers = Math.max(...pis) + .1;
      f.lineCap = 'round'; anneau(f, C[0], C[1], A, B, '127,168,255', .10, tel ? 60 : 92, de, vers);
      anneau(f, C[0], C[1], A + (tel ? 31 : 47), B + (tel ? 31 : 47), '127,168,255', .45, 1.2, de, vers);
    }
  }
}
const GRAINS = d => d == null || d < .05 ? 0 : Math.min(9, Math.round(1.5 + Math.log10(1 + d) * 3));
function iris(t, p) {
  const [x, y] = C, r = (tel ? 46 : 78) * p;
  for (let i = 0; i < 84; i++) { /* les fibres de l'iris : la signature de Laneyes */
    const a = i / 84 * 6.2832 + t * .05, l = .56 + .12 * Math.sin(i * 2.7) + .06 * Math.sin(t * 1.6 + i * .5);
    g.beginPath(); g.moveTo(x + Math.cos(a) * r * l, y + Math.sin(a) * r * l); g.lineTo(x + Math.cos(a) * r * .93, y + Math.sin(a) * r * .93);
    g.strokeStyle = `rgba(95,242,196,${.14 + .2 * (i % 3 === 0)})`; g.lineWidth = 1; g.stroke();
  }
  for (let i = 0; i < 3; i++) anneau(g, x, y, r, r, '95,242,196', .85, 2, t * .5 + i * 2.094, t * .5 + i * 2.094 + 1.2);
  for (let i = 0; i < 6; i++) anneau(g, x, y, r * .5, r * .5, '232,246,243', .5, 1.4, -t * .8 + i * 1.047, -t * .8 + i * 1.047 + .6);
  anneau(g, x, y, r * 1.14, r * 1.14, '150,230,220', .16, 1);
  g.setLineDash([2, 9]); g.lineDashOffset = -t * 9; anneau(g, x, y, r * 1.28, r * 1.28, '127,168,255', .4, 1.2); g.setLineDash([]);
}
let balayage = 0, passes = new Set();
/* Ambiance : la lumière de projection de l'hologramme respire et tourne. Un voile large, sans grain
   ni trait : rien qui puisse passer pour du trafic. */
function lumiere(t, p) {
  const R = Math.max(A, B) * 1.15, force = (tel ? .75 : 1) * p, souffle = .5 + .5 * Math.sin(t * 1.5);
  g.save(); g.translate(...C); g.scale(1, B / A);
  const c = g.createConicGradient(t * .4, 0, 0);
  [[0, 0], [.14, 1], [.3, 0], [.5, 0], [.64, 1], [.8, 0], [1, 0]].forEach(([k, v]) => c.addColorStop(k, `rgba(95,215,230,${v * .065 * force})`));
  g.fillStyle = c; g.beginPath(); g.arc(0, 0, A * 1.1, 0, 6.2832); g.fill(); g.restore();
  const h = g.createRadialGradient(C[0], C[1], 0, C[0], C[1], R * (.55 + .25 * souffle));
  h.addColorStop(0, `rgba(95,242,196,${(.03 + .055 * souffle) * force})`); h.addColorStop(1, 'rgba(95,242,196,0)');
  g.fillStyle = h; g.fillRect(0, 0, W, H);
}
function dessiner(now) {
  const t = calme.matches ? 0 : now / 1000, p = calme.matches ? 1 : Math.max(0, Math.min((now - t0) / 1100, 1)) /* l'image peut dater d'avant le clic */, doux = 1 - (1 - p) ** 3;
  g.clearRect(0, 0, W, H);
  const z = window.Zoom && Zoom.avancer(now);
  if (!z) peindreReseau(now, t, doux);
  else if (z.a > .01) {
    g.save(); g.globalAlpha = z.a; g.translate(z.sx, z.sy); g.scale(z.k, z.k); g.translate(-z.x, -z.y);
    peindreReseau(now, t, doux); g.restore();
  }
  if (window.Zoom) { Zoom.peindre(g, t); }
}
function peindreReseau(now, t, doux) {
  g.drawImage(fond, 0, 0, W, H);
  if (!calme.matches) lumiere(t, doux);
  for (const l of liens) {
    const la = !l.la || l.la();
    let pts = l.c;
    if (doux < 1) pts = [l.c[0], entre(l.c[0], l.c[1], doux), point(l.c, doux)];
    if (!la) g.setLineDash([3, 6]); else if (l.onde) { g.setLineDash([2, 5]); g.lineDashOffset = -t * 18; }
    trace(g, pts); g.strokeStyle = `rgba(${la ? l.coul : '86,102,109'},${la ? .1 : .3})`; g.lineWidth = l.gros ? 9 : la ? 6 : 1; g.stroke();
    if (la) { g.strokeStyle = `rgba(${l.coul},.55)`; g.lineWidth = l.gros ? 2 : 1.2; g.stroke(); }
    g.setLineDash([]); g.lineDashOffset = 0;
    if (l.sens && direct() && doux === 1 && la) l.sens.forEach((debit, s) => {
      const n = GRAINS(debit), v = .12 + Math.log10(1 + (debit || 0)) * .14, coul = s ? '255,192,97' : l.coul === '127,168,255' ? '190,210,255' : '200,255,235';
      for (let i = 0; i < n; i++) {
        let k = (t * v + i / n + s * .5 / n) % 1; if (s) k = 1 - k;
        for (let j = 0; j < 4; j++) { const q = point(l.c, Math.max(0, Math.min(1, k + (s ? j : -j) * .018)));
          g.fillStyle = `rgba(${coul},${(.95 - j * .26) * Math.sin(Math.PI * k) ** .4})`; g.beginPath(); g.arc(q[0], q[1], 2.6 - j * .5, 0, 6.2832); g.fill(); }
      }
    });
  }
  if (vue === 'maison') {
    iris(t, doux);
    anneau(g, C[0], C[1], A, B, '95,242,196', .5, 1.4, t * .22, t * .22 + .45);
    anneau(g, C[0], C[1], A, B, '127,168,255', .35, 1.4, t * .22 + 3.4, t * .22 + 3.7);
    const onde = (t % 4.5) / 4.5; if (!calme.matches) anneau(g, C[0], C[1], A * onde, B * onde, '95,242,196', .16 * (1 - onde), 1.5);
  } else points(t, doux);
  if (balayage) {
    const k = Math.max(0, now - balayage) / 3600, a = -Math.PI / 2 + k * 6.2832, R = Math.hypot(A, B) + 60;
    if (k >= 1) { if (scanFini()) finBalayage(); else { balayage = now; passes = new Set(); } }
    else {
      g.save(); g.translate(...C); g.scale(1, B / A);
      const c = g.createConicGradient(a - 1.1, 0, 0); c.addColorStop(0, 'rgba(95,242,196,0)'); c.addColorStop(1.1 / 6.2832, 'rgba(95,242,196,.3)'); c.addColorStop(1.1 / 6.2832 + .001, 'rgba(95,242,196,0)');
      g.fillStyle = c; g.beginPath(); g.moveTo(0, 0); g.arc(0, 0, A * 1.15, a - 1.1, a); g.fill();
      g.strokeStyle = 'rgba(200,255,235,.8)'; g.lineWidth = 1.5; g.beginPath(); g.moveTo(0, 0); g.lineTo(Math.cos(a) * A * 1.15, Math.sin(a) * A * 1.15); g.stroke(); g.restore();
      for (const [app, ang] of angles) { const tour = (ang + Math.PI / 2 + 12.5664) % 6.2832 / 6.2832;
        if (tour <= k && !passes.has(app) && present(app)) { passes.add(app); const e = EL.get(app.id); e.classList.remove('flash', 'entre'); void e.offsetWidth; e.classList.add('flash'); } }
    }
  }
}
function points(t, p) {
  anneau(g, C[0], C[1], A, B, '127,168,255', .14, 1); anneau(g, C[0], C[1], A, B, '127,168,255', .5, 1.6, t * .2, t * .2 + .5);
  for (const [a, c] of P) {
    const pods = D.cluster.pods.filter(x => x.noeud === a.k3s.nom), r1 = (tel ? 33 : 48), ecart = tel ? 11 : 17;
    const disque = g.createRadialGradient(c[0], c[1], 8, c[0], c[1], (r1 + ecart * 2) * p);
    disque.addColorStop(0, 'rgba(127,168,255,.20)'); disque.addColorStop(1, 'rgba(127,168,255,0)');
    g.fillStyle = disque; g.beginPath(); g.arc(c[0], c[1], (r1 + ecart * 2) * p, 0, 6.2832); g.fill();
    const premier = Math.min(pods.length, 12), rangs = [premier, pods.length - premier];
    let i = 0;
    rangs.forEach((n, rang) => {
      if (!n) return;
      const r = (r1 + rang * ecart) * p, tourne = t * (rang ? -.18 : .26);
      anneau(g, c[0], c[1], r, r, '150,200,255', .16, 1);
      anneau(g, c[0], c[1], r, r, '95,242,196', .55, 1.4, tourne * 2, tourne * 2 + .7);
      for (let k = 0; k < n; k++, i++) {
        const pod = pods[i], an = k / n * 6.2832 + tourne, x = c[0] + Math.cos(an) * r, y = c[1] + Math.sin(an) * r, vu = !espace || pod.namespace === espace;
        g.globalAlpha = vu ? 1 : .12; g.fillStyle = teinte(pod.namespace);
        g.beginPath(); g.arc(x, y, (tel ? 2.6 : 3.8) * (espace && vu ? 1.6 : 1), 0, 6.2832); g.fill();
        g.globalAlpha = vu ? .2 : .03; g.beginPath(); g.arc(x, y, (tel ? 5.5 : 8.5), 0, 6.2832); g.fill(); g.globalAlpha = 1;
      }
    });
  }
}
let boucle = 0;
function image(now) { boucle = 0; dessiner(now); animer(); }
function animer() {
  if (!visible || !D || !W || document.hidden || boucle) return;
  boucle = requestAnimationFrame(calme.matches ? (now) => { boucle = 0; dessiner(now); } : image);
}
document.addEventListener("visibilitychange", () => { if (!document.hidden && visible) { animer(); charger(); } else clearTimeout(minuteurLecture); });
calme.addEventListener("change", animer);

/* ---------- résumé, scan, frise ---------- */
function resume() {
  const l = AUTRES.concat(BOX.pseudo ? [] : BOX).filter(existe);
  const bloques = l.filter((a) => a.statut === "bloque").length;
  const items = [["on", l.filter(present).length, "présents", "var(--menthe)"], ["off", l.filter((a) => !present(a)).length, "absents", "var(--doux)"],
    ["id", l.filter((a) => a.inconnu).length, "à identifier", "var(--ambre)"], ["bloc", bloques, bloques > 1 ? "bloqués" : "bloqué", "var(--rouge)"]];
  const actif = document.activeElement?.dataset?.f;
  S("#resume").innerHTML = items.map(([k, n, t, c]) => `<button class="puce" type="button" data-f="${k}" aria-pressed="${filtre === k}" style="--c:${c}"><b>${n}</b>${t}</button>`).join("");
  if (actif) S(`#resume [data-f="${actif}"]`)?.focus();
}
S("#resume").onclick = (e) => { const b = e.target.closest("[data-f]"); if (!b) return; filtre = filtre === b.dataset.f ? null : b.dataset.f; resume(); APP.forEach(etatDe); };
S("#retour").onclick = () => { vue = "maison"; t0 = performance.now(); reposer(); };

function commencerBalayage() {
  if (balayage) return;
  if (D && !direct()) { arreterLecture(); instant = derniere(); reposer(); }
  if (vue !== "maison") { vue = "maison"; reposer(); }
  passes = new Set(); balayage = performance.now(); S("#scan").classList.add("tourne"); animer();
}
const scanFini = () => !demandeLocale && D?.scan.en_cours?.type !== "quick";
function finBalayage() { balayage = 0; S("#scan").classList.remove("tourne"); }

function frise() {
  const c = S("#histo"), q = Math.min(devicePixelRatio || 1, 2), w = c.clientWidth, h = c.clientHeight, x = c.getContext("2d");
  if (!w) return;
  const n = D.presence.cases, lignes = Object.values(D.presence.appareils), comptes = Array.from({ length: n }, (_, i) =>
    lignes.every((l) => l[i] === "-") ? null : lignes.filter((l) => l[i] === "1").length);
  c.width = w * q; c.height = h * q; x.setTransform(q, 0, 0, q, 0, 0);
  const max = Math.max(...comptes.map((v) => v || 0), 1), pas = w / n;
  comptes.forEach((s, i) => {
    /* aucun scan : un point au ras du sol, pas une barre à zéro */
    const v = s == null ? 1.5 : Math.max(s / max * (h - 6), 1.5);
    x.fillStyle = s == null ? "rgba(150,230,220,.12)" : i <= instant ? "rgba(95,242,196,.55)" : "rgba(150,230,220,.16)";
    x.beginPath(); x.roundRect(i * pas + .5, h - v, Math.max(pas - 1.5, 1), v, 1.5); x.fill();
  });
}
function horloge() {
  const cur = S("#curseur"), t = new Date(finA(instant));
  cur.max = derniere(); cur.value = instant;
  const h = t.toLocaleTimeString("fr-FR", { hour: "2-digit", minute: "2-digit" }), j = t.toLocaleDateString("fr-FR", { weekday: "short", day: "numeric" });
  const hier = t.toDateString() !== new Date().toDateString(), texte = direct() ? "Maintenant" : periode === "7j" ? `${j}, ${t.getHours()} h` : `${hier ? "Hier" : "Aujourd'hui"}, ${h}`;
  S("#heure").textContent = texte; cur.setAttribute("aria-valuetext", texte); S("#rejeu").classList.toggle("passe", !direct());
  document.querySelectorAll("[data-periode]").forEach((b) => b.setAttribute("aria-pressed", String(b.dataset.periode === periode)));
}
function reposer(stable = false) { S("#scene").classList.toggle("stable", stable); placer(); window.Zoom?.construire(); resume(); frise(); horloge(); animer(); }
function regler(v) { instant = Math.max(0, Math.min(derniere(), +v)); reposer(true); }
let lecture = null;
const arreterLecture = () => { clearInterval(lecture); lecture = null; S("#lecture").classList.remove("lit"); S("#lecture").setAttribute("aria-label", "Lire la période"); };
/* Fermée, la barre n'est qu'un bouton et la carte montre maintenant ; dépliée, elle rejoue la période. */
function plier(ferme) {
  if (S("#rejeu").hidden === ferme) return;
  S("#rejeu").hidden = ferme; S("#revoir").hidden = !ferme; S("#revoir").setAttribute("aria-expanded", String(!ferme)); S("#temps").classList.toggle("deplie", !ferme);
}
S("#revoir").onclick = (e) => { if (!D) return; plier(false); frise(); horloge(); if (!calme.matches) S("#lecture").click(); if (!e.detail) S("#lecture").focus(); };
S("#rejeu").addEventListener("keydown", (e) => { if (e.key === "Escape") { e.stopPropagation(); S("#direct").click(); S("#revoir").focus(); } });
S("#curseur").oninput = (e) => { if (!D) return; arreterLecture(); regler(e.target.value); };
S("#direct").onclick = () => { if (!D) return; arreterLecture(); plier(true); regler(derniere()); };
S("#lecture").onclick = () => {
  if (!D) return;
  if (lecture) { arreterLecture(); return; }
  S("#lecture").classList.add("lit"); S("#lecture").setAttribute("aria-label", "Mettre en pause");
  regler(direct() ? 0 : instant); lecture = setInterval(() => { regler(instant + 1); if (direct()) arreterLecture(); }, periode === "7j" ? 90 : 140);
};
S("#periodes").onclick = (e) => { const b = e.target.closest("[data-periode]"); if (!b || b.dataset.periode === periode || !D) return;
  arreterLecture(); periode = b.dataset.periode; instant = derniere(); charger(); };

/* ---------- ce que la fiche demande à la carte ---------- */
const bandeau = (l) => `<div class="bandeau">${[...l].map((x) => `<i class="${x === "1" ? "on" : x === "-" ? "vide-scan" : ""}"></i>`).join("")}</div>`;
function liaisonHtml(id) {
  const a = parId.get(+id);
  if (!a) return `<p class="secondaire">Liaison inconnue.</p>`;
  const L = D.livebox, l = a.liaison;
  if (a.box) return L.internet.rx != null && L.internet.tx != null
    ? `<p class="gros">Sortie Internet${L.internet.lien === false ? " · lien coupé" : ""}</p><p class="mono">↓ ${nb(L.internet.rx)} Mb/s · ↑ ${nb(L.internet.tx)} Mb/s</p>` : `<p class="gros">Sortie Internet</p><p class="petit">Débit inconnu pour l'instant.</p>`;
  if (!l) return `<p class="gros">Sur le réseau Maison</p><p class="petit">${L.etat === "direct" ? "La Livebox ne dit pas par où il est relié." : L.etat === "chargement" ? "Lecture de la liaison…" : "Liaison inconnue : Home Assistant n'a pas répondu."}</p>`;
  if (l.interface.startsWith("vap")) {
    const n = { excellent: 4, very_good: 4, good: 3, bon: 3, fair: 2, weak: 1, very_weak: 1 }[l.signal] || 0;
    const mot = { excellent: "excellent", very_good: "très bon", good: "bon", fair: "moyen", weak: "faible", very_weak: "très faible" }[l.signal] || l.signal;
    return `<p class="gros">Wi-Fi ${esc(libBande(a).replace("Wi-Fi", ""))}</p>` + (l.signal ? `<p><span class="signal" aria-hidden="true">${[7, 10, 13, 16].map((h, k) => `<i class="${k < n ? "on" : ""}" style="height:${h}px"></i>`).join("")}</span>signal ${esc(mot)}</p>` : "");
  }
  const m = AUTRES.filter((x) => x.liaison?.interface === l.interface && x !== a), d = debitPort(l.interface);
  return `<p class="gros">Câble · ${esc(libPort(l.interface))} de la box</p>` + (d != null ? `<p class="mono">${nb(d)} Mb/s sur ce port en ce moment</p>` : "")
    + (m.length ? `<p class="petit">Partagé avec ${esc(m.map((x) => x.nom).join(", "))} : ce débit est celui du port, pas d'un seul appareil.</p>` : "");
}
function jourHtml(id) {
  const l = D?.presence.appareils[id];
  if (!l) return "";
  const sus = [...l].filter((c) => c !== "-").length, vus = [...l].filter((c) => c === "1").length, d = periode === "7j" ? "7 j" : "24 h";
  return `<h2>Présence, ${periode === "7j" ? "7 jours" : "24 heures"}<span>${sus ? Math.round(vus / sus * 100) + " %" : "aucun scan"}</span></h2>${bandeau(l)}<div class="frise-axe mono"><span>−${d}</span><span>maintenant</span></div>`
    + (dansLaFenetre(D.fiable_depuis, periode === "7j" ? 7 : 1) ? `<p class="petit">Vérifiée depuis le ${dateHeure(D.fiable_depuis)} ; avant, un appareil parti pouvait rester affiché présent.</p>` : "");
}
let choisi = null;
function choisir(id) {
  if (choisi) choisi.classList.remove("sel");
  choisi = visible ? EL.get(+id) || null : null;
  if (!choisi || choisi.hidden) return null;
  choisi.classList.add("sel");
  const r = choisi.querySelector(".l").getBoundingClientRect();
  return [r.left + r.width / 2, r.top + r.height / 2];
}

/* Un nœud du cluster : ses pods, dans la même fenêtre que les autres dialogues. */
function ouvrirNoeud(a) {
  const pods = D.cluster.pods.filter((p) => p.noeud === a.k3s.nom), ns = [...new Set(pods.map((p) => p.namespace))].sort(), F = S("#dialogue-noeud");
  S("#noeud-nom").textContent = a.nom;
  S("#noeud-sous").textContent = `${a.k3s.control_plane ? "Nœud de contrôle" : "Nœud"} · ${pods.length} pods`;
  S("#noeud-corps").innerHTML = ns.map((n) => `<section class="fiche-bloc"><h2><span><i class="grain" style="background:${teinte(n)}"></i>${esc(n)}</span></h2><div class="prises">${pods.filter((p) => p.namespace === n).map((p) => `<span>${esc(p.app)}</span>`).join("")}</div></section>`).join("") || `<p class="vide">Aucun pod sur ce nœud.</p>`;
  const b = S("#noeud-fiche"); b.hidden = !!a.pseudo; b.onclick = () => { F.close(); ouvrirFiche(a.id); };
  F.showModal();
}
S("#dialogue-noeud").addEventListener("click", (e) => { if (e.target === e.currentTarget) e.currentTarget.close(); });

new ResizeObserver(() => {
  const r = S("#scene").getBoundingClientRect(), q = Math.min(devicePixelRatio || 1, 2);
  W = r.width; H = r.height;
  if (!W || !H) return;
  tel = W < 700; toile.width = Math.round(W * q); toile.height = Math.round(H * q);
  /* affichée à sa taille exacte : sinon le navigateur la redimensionne à chaque image */
  toile.style.width = toile.width / q + "px"; toile.style.height = toile.height / q + "px"; g.setTransform(q, 0, 0, q, 0, 0);
  if (D) { reposer(true); dessiner(performance.now()); }
}).observe(S("#scene"));

window.CarteScene = {
  get D() { return D; }, get APP() { return APP; }, get W() { return W; }, get H() { return H; }, get C() { return C; }, get tel() { return tel; },
  get net() { return { e: net, px: W / 2, py: tel ? 28 : 34 }; },
  get AUTRES() { return AUTRES; }, get periode() { return periode; },
  P, EL, calme, teinte, nb, icone, existe, libPort, libBande, debitPort, direct, animer, reposer: () => placer(),
};
return {
  montrer() { visible = true; t0 = performance.now(); signature = ""; if (D) { reposer(); } charger(); },
  cacher() { visible = false; arreterLecture(); clearTimeout(minuteurLecture); cancelAnimationFrame(boucle); boucle = 0; },
  charger,
  async pret() { if (!D) await charger(); return !!D; },
  scanDemande(actif) { demandeLocale = actif; if (actif && visible && D) commencerBalayage(); },
  genreHtml: (id) => { const a = parId.get(+id); return a ? icone(a.genre) : icone("autre"); },
  liaisonHtml: (id) => D ? liaisonHtml(id) : `<p class="petit">Liaison inconnue pour l'instant.</p>`, jourHtml, choisir,
};
})();
