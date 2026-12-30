/* Laneyes — zoom dans l'hologramme. La caméra va d'un objet à ce qu'il contient : réseau, nœud,
   application, pod ; appareil puis sa fiche ; Livebox, port, fiche d'un appareil relié. `u` est la profondeur (0 = réseau, 1 = nœud…) ; entre deux entiers, on voyage.
   Le voyage est un vrai zoom vers un point fixe, et se cale toujours sur un niveau : on ne se perd pas. */
"use strict";
window.Zoom = (() => {
const X = window.CarteScene, S = (q) => document.querySelector(q), PAS = 7;
const ROLES = {
  homeassistant: "La domotique de la maison", "home-fonta-homefonta": "Le site home-fonta.fr", "famille-fonta": "L'arbre généalogique de la famille",
  coredns: "Les noms des services du cluster", "metrics-server": "Mesure le CPU et la mémoire des pods", "sealed-secrets-controller": "Déchiffre les secrets rangés dans Git",
  loki: "Garde les journaux du cluster", "loki-promtail": "Envoie les journaux du nœud à Loki", "loki-canary": "Vérifie que Loki reçoit bien les journaux",
  suwayomi: "La bibliothèque de mangas", kavita: "La lecture des mangas", autobrr: "Surveille les annonces de sorties", overseerr: "Les demandes de films et de séries", ntfy: "Envoie les alertes sur le téléphone",
  "jellyfin-exporter": "Mesure la médiathèque Jellyfin, qui tourne sur le NAS", "prometheus-node-exporter": "Mesure la santé du nœud", "qnap-snmp-exporter": "Mesure la santé du NAS",
  reflector: "Recopie le certificat du site partout où il sert", "ingress-nginx-controller": "La porte d'entrée des sites", "argocd-redis": "La mémoire rapide d'ArgoCD", "argocd-dex-server": "La connexion à ArgoCD",
  "argocd-server": "L'interface d'ArgoCD", "argocd-application-controller": "Applique au cluster ce qui est dans Git", "argocd-applicationset-controller": "Génère les applications d'ArgoCD", "argocd-repo-server": "Lit le dépôt Git", "argocd-notifications-controller": "Prévient des déploiements",
  "cert-manager": "Renouvelle les certificats des sites", "cert-manager-cainjector": "Distribue les certificats internes", "cert-manager-webhook": "Contrôle les demandes de certificat",
  "arnrc-gateway": "La passerelle web du salon ARNrc", "arnrc-ircd": "Le serveur du salon ARNrc", laneyes: "Cette page", pihole: "Le DNS et le blocage des publicités", grafana: "Les tableaux de bord", prometheus: "Garde les mesures du cluster", ghost: "Le blog", mysql: "La base de données",
};
const ICONE_APP = '<svg viewBox="0 0 24 24" aria-hidden="true"><path d="M12 3l7.5 4.3v9.4L12 21l-7.5-4.3V7.3zM4.7 7.4L12 11.6l7.3-4.2M12 11.6V21"/></svg>';
const ICONE_POD = '<svg viewBox="0 0 24 24" aria-hidden="true"><path d="M12 3.5l7.4 4.2v8.6L12 20.5l-7.4-4.2V7.7z"/><circle cx="12" cy="12" r="2.6"/></svg>';
const ICONE_PORT = '<svg viewBox="0 0 24 24" aria-hidden="true"><rect x="4" y="5" width="16" height="14" rx="3"/><path d="M8 19v-5h8v5M9.5 8.5v2.5M12 8.5v2.5M14.5 8.5v2.5"/></svg>';
const ICONE_WIFI = '<svg viewBox="0 0 24 24" aria-hidden="true"><path d="M4 10a12 12 0 0 1 16 0M7 13.5a7.5 7.5 0 0 1 10 0M10 17a3 3 0 0 1 4 0"/></svg>';
const ICONE_FLOU = '<svg viewBox="0 0 24 24" aria-hidden="true"><circle cx="12" cy="12" r="8" stroke-dasharray="3 3.3"/><path d="M12 12h.01"/></svg>';
const roleDe = (p) => ROLES[p.app] || ROLES[p.app.replace(`${p.namespace}-`, "")];
const doux = (a, b, v) => { const t = Math.max(0, Math.min(1, (v - a) / (b - a))); return t * t * (3 - 2 * t); };
const mi = (v) => v == null ? "" : v >= 1000 ? `${(v / 1024).toFixed(1).replace(".", ",")} Gi` : `${v} Mi`;
const duree = (s) => s < 5400 ? `${Math.round(s / 60)} min` : s < 172800 ? `${Math.round(s / 3600)} h` : `${Math.round(s / 86400)} j`;

let racine = null, chemin = [], u = 0, cible = 0, stable = 0, avant = 0, minuteur = 0, dernierBouge = 0, montre = "";
const details = new Map(), debits = new Map(), els = new Map();   /* détails lus par nœud ; éléments HTML par identifiant */
const couche = document.createElement("div"); couche.id = "zoom";  /* après le fil et le centre : au clavier, on tombe tout de suite sur ce qui entoure */
const fil = document.createElement("nav"); fil.id = "fil"; fil.setAttribute("aria-label", "Niveau de zoom"); fil.hidden = true;
const coeur = document.createElement("div"); coeur.id = "coeur"; coeur.hidden = true;
const volet = document.createElement("section"); volet.id = "volet"; volet.hidden = true;
const dit = document.createElement("p"); dit.className = "sr"; dit.setAttribute("aria-live", "polite");
S("#noeuds").after(fil, coeur, volet, couche, dit);

/* ---------- l'arbre ---------- */
const detail = (pod) => details.get(pod.noeud)?.pods?.find((d) => d.nom === pod.nom && d.namespace === pod.namespace);
const muette = (noeud) => details.get(noeud)?.etat === "muette";
const VUE = 1.15;   /* taille d'un objet quand on est dessus */
const couleur = (o) => o.espace ? X.teinte(o.espace) : o.type === "prise" ? "#7fa8ff" : o.type === "port" ? (!o.relies.length ? "#7d9198" : o.wifi ? "#7fa8ff" : o.flou ? "#7d9198" : "#5ff2c4") : o.a ? teinteAppareil(o.a) : "#5ff2c4";
const teinteAppareil = (a) => a.statut === "bloque" ? "#ff6b76" : !a.is_online ? "#7d9198" : a.inconnu ? "#ffc061" : "#5ff2c4";
const cleLien = (a) => !a.liaison ? null : a.liaison.interface.startsWith("vap") ? "w:" + X.libBande(a) : a.liaison.interface;
const memePort = (a) => { const c = cleLien(a); return c ? X.AUTRES.filter((x) => x !== a && cleLien(x) === c) : []; };
const fiche = (a, prefixe) => ({ id: `f:${prefixe}/${a.id}`, type: "fiche", nom: a.nom, a });
/* Ports ouverts vus au dernier scan approfondi, réunis par rôle. Un service inconnu garde son nom technique. */
const PRISES = {
  partage: ["Partage de fichiers", '<path d="M3.5 7a2 2 0 0 1 2-2h4l2 2.5h7a2 2 0 0 1 2 2V17a2 2 0 0 1-2 2h-13a2 2 0 0 1-2-2z"/>'],
  web: ["Page web", '<circle cx="12" cy="12" r="8.5"/><path d="M3.5 12h17M12 3.5c3 3 3 14 0 17M12 3.5c-3 3-3 14 0 17"/>'],
  sauvegarde: ["Sauvegarde", '<path d="M4 12a8 8 0 1 1 2.5 5.8M4 18.5V13.5h5"/><path d="M12 8v4.5l3 1.5"/>'],
  distance: ["Accès à distance", '<rect x="3.5" y="5" width="17" height="14" rx="2.5"/><path d="M7.5 10l2.5 2-2.5 2M12.5 14.5h4"/>'],
  dns: ["Noms de domaine (DNS)", '<path d="M5 6h9l4 3-4 3H5zM8 12v8"/>'],
  annuaire: ["Annuaire de services", '<rect x="5" y="4" width="14" height="16" rx="2"/><path d="M9 9h6M9 13h6"/>'],
  impression: ["Impression", '<path d="M7 9V4h10v5M7 17H4.5V9h15v8H17M7 14h10v6H7z"/>'],
  base: ["Base de données", '<ellipse cx="12" cy="6.5" rx="7" ry="2.8"/><path d="M5 6.5v11c0 1.6 3.1 2.8 7 2.8s7-1.2 7-2.8v-11"/>'],
  autre: ["", '<circle cx="12" cy="12" r="7.5"/><path d="M12 12h.01"/>'],
};
const roleDuPort = (p) => { const s = p.service || "", n = +p.port;
  return /^(ftp|nfs|afp|netbios|microsoft-ds|smb)/.test(s) || [21, 139, 445, 548, 2049].includes(n) ? "partage" : /^https?/.test(s) ? "web" : s === "rsync" ? "sauvegarde"
    : /^(ssh|telnet|vnc|ms-wbt-server)/.test(s) ? "distance" : s === "domain" ? "dns" : s === "rpcbind" ? "annuaire" : /^(ipp|printer|jetdirect)/.test(s) ? "impression" : /^(mysql|postgresql|redis|mongod)/.test(s) ? "base" : "autre"; };
function prises(a) {
  let l = []; try { l = JSON.parse(a.open_ports || "[]") || []; } catch (e) { /* relevé illisible : rien à montrer */ }
  const g = new Map();
  for (const p of l) { const c = roleDuPort(p), nom = PRISES[c][0] || (p.service && p.service !== "unknown" ? p.service : "service inconnu"), cle = c + nom; if (!g.has(cle)) g.set(cle, { c, nom, n: [] }); g.get(cle).n.push(p.port); }
  return [...g.values()].map((x) => ({ id: `o:${a.id}/${x.c}${x.nom}`, type: "prise", nom: x.nom, numeros: [...new Set(x.n)], dessin: PRISES[x.c][1], a }));
}
/* la fiche d'un appareil se trouve au bout du zoom sur lui-même : même place, plus près */
function centrer(parent) { const c = Object.assign(fiche(parent.a, "soi"), { nom: "fiche", parent, central: true, dx: 0, dy: 0, k: parent.k * PAS, x: parent.x, y: parent.y }); parent.enfants.unshift(c); }
/* `droit` : le premier tout en haut ; `ouvert` : part du tour laissée libre en bas, pour le texte */
function disposer(parent, enfants, petit, droit = false, ouvert = 0) {
  /* à intervalles égaux sur une ellipse, en pixels d'écran au niveau du parent */
  const { W, H, tel } = X, k = petit ? .74 : 1, A = (tel ? W / 2 - 47 : Math.min(W * .37, 600)) * k, B = (tel ? H * .5 - 40 : H * .5 - 84) * k, N = 360, n = enfants.length;
  const pt = (i) => { const a = -Math.PI / 2 + i / N * 2 * Math.PI; return [Math.cos(a) * A, Math.sin(a) * B]; }, long = [0];
  for (let i = 1; i <= N; i++) { const p = pt(i), q = pt(i - 1); long.push(long[i - 1] + Math.hypot(p[0] - q[0], p[1] - q[1])); }
  const part = (i) => ouvert ? ((n === 1 ? 0 : (i / (n - 1) - .5) * (1 - ouvert)) + 1) % 1 : (i + (n % 2 || droit ? 0 : .5)) / n;
  enfants.forEach((e, i) => { const l = part(i) * long[N], [dx, dy] = pt(long.findIndex((v) => v >= l - 1e-6));
    Object.assign(e, { parent, dx, dy, k: parent.k * PAS, x: parent.x + dx / parent.k, y: parent.y + dy / parent.k }); });
  parent.enfants = enfants; parent.A = A; parent.B = B;
}
/* Le même objet s'ouvre de la même façon où qu'on le rencontre : sur la carte, sur un port, à côté d'un voisin.
   Ce qu'il contient n'est calculé qu'en y entrant : deux voisins se contiennent l'un l'autre. */
const appareil = (a, prefixe) => ({ id: `a:${prefixe}/${a.id}`, type: a.k3s ? "noeud" : "appareil", nom: a.nom, a, relu: true });
function ouvrirContenu(n) {
  const a = n.a; n.relu = false; n.enfants = [];
  if (n.type === "appareil") { disposer(n, memePort(a).map((b) => appareil(b, n.id)).concat(prises(a)), false, false, X.tel ? .34 : 0); if (!a.pseudo) centrer(n); return; }
  const espaces = {}, pod = (x) => ({ id: `p:${x.namespace}/${x.nom}`, type: "pod", nom: x.app || x.nom, pod: x, espace: x.namespace });
  X.D.cluster.pods.concat(X.D.cluster.pods_hote || []).filter((x) => x.noeud === a.k3s.nom).forEach((x) => (espaces[x.namespace] ||= []).push(x));
  /* une application d'un seul pod s'ouvre directement sur lui */
  disposer(n, Object.keys(espaces).sort().map((e) => espaces[e].length === 1 ? pod(espaces[e][0]) : { id: `e:${a.k3s.nom}/${e}`, type: "app", nom: e, espace: e, pods: espaces[e] }), false, false, X.tel ? .13 : X.H < 640 ? .12 : 0);
  n.pods = Object.values(espaces).flat();
  n.enfants.filter((e) => e.type === "app").forEach((e) => disposer(e, e.pods.map(pod), true));
  centrer(n);
}
function construire() {
  const { D, APP, P, C } = X;
  racine = { id: "reseau", type: "reseau", nom: "Réseau", x: C[0], y: C[1], k: 1, enfants: [] };
  const poser = (a, type, id) => { const p = P.get(a), n = { id, type, nom: a.nom, a, parent: racine, x: p[0], y: p[1], k: PAS, enfants: [] }; racine.enfants.push(n); return n; };
  for (const a of APP) {
    if (!P.has(a) || !X.existe(a)) continue;
    if (a.box) { { const n = poser(a, "box", "box"); construireBox(n); centrer(n); } continue; }
    ouvrirContenu(poser(a, a.k3s ? "noeud" : "appareil", "a:" + a.id));
  }
  /* on garde le chemin ouvert ; un objet disparu nous ramène à son parent */
  const neuf = [racine];
  for (const c of chemin.slice(1)) { const t = neuf.at(-1).enfants?.find((e) => e.id === c.id); if (!t) break; if (t.relu) ouvrirContenu(t); neuf.push(t); }
  chemin = neuf;
  const fond = chemin.length - 1;
  if (cible > fond) { cible = stable = fond; }
  if (u > fond) u = fond;
  accorder();
}
function construireBox(n) {
  const L = X.D.livebox, groupes = {};
  for (const a of X.AUTRES) if (a.liaison) (groupes[cleLien(a)] ||= []).push(a);
  const ports = [...new Set([...Object.keys(L.ports), ...Object.keys(groupes).filter((c) => !c.startsWith("w:"))])].sort();
  const flous = L.etat === "direct" ? X.AUTRES.filter((a) => !a.liaison && a.is_online) : [];
  disposer(n, [...ports.map((c) => ({ id: "i:" + c, type: "port", port: c, nom: X.libPort(c), relies: groupes[c] || [] })),
    ...Object.keys(groupes).filter((c) => c.startsWith("w:")).sort().map((c) => ({ id: "i:" + c, type: "port", wifi: true, nom: c.slice(2), relies: groupes[c] })),
    ...(flous.length ? [{ id: "i:flou", type: "port", flou: true, nom: "Liaison non vue", relies: flous }] : [])]);
  n.enfants.forEach((e) => disposer(e, e.relies.map((a) => appareil(a, e.id)), e.relies.length < 5 && !X.tel, X.tel && e.relies.length < 5));
}
const existants = () => chemin.slice(1).flatMap((c) => c.enfants || []).filter((e) => !e.central);
function accorder() {
  /* seuls les objets du chemin ouvert ont un élément à l'écran */
  const utiles = new Map(existants().map((e) => [e.id, e]));
  for (const [id, e] of els) if (!utiles.has(id)) { e.remove(); els.delete(id); }
  for (const [id, o] of utiles) {
    let e = els.get(id);
    if (!e) {
      e = document.createElement("button"); e.type = "button"; e.className = o.parent.type === "app" ? "n z seul" : "n z"; e.hidden = true; e.style.setProperty("--d", `-${(Math.random() * 6).toFixed(2)}s`);
      e.innerHTML = `<span class="l"></span><b></b><small></small>`;
      couche.append(e); els.set(id, e);
    }
    e.onclick = () => descendre(o);
    const ic = o.type === "app" ? ICONE_APP : o.type === "pod" ? ICONE_POD : o.type === "port" ? (o.wifi ? ICONE_WIFI : o.flou ? ICONE_FLOU : ICONE_PORT) : o.type === "prise" ? `<svg viewBox="0 0 24 24" aria-hidden="true">${o.dessin}</svg>` : X.icone(o.a.genre);
    if (e.dataset.ic !== ic) { e.dataset.ic = ic; e.querySelector(".l").innerHTML = ic; }
    e.style.setProperty("--c", couleur(o));
    ecrire(o, e);
  }
}
function ecrire(o, e = els.get(o.id)) {
  if (!e) return;
  if (o.type === "prise") {
    const n = `port${o.numeros.length > 1 ? "s" : ""} ${o.numeros.join(", ")}`;
    e.classList.add("prise"); e.querySelector("b").textContent = o.nom; e.querySelector("small").textContent = o.numeros.join(", "); e.setAttribute("aria-label", `${o.nom}, ${n}. Ouvrir la fiche`); return;
  }
  if (o.type === "port" || o.a) {
    const d = o.port ? X.debitPort(o.port) : null, n = o.relies?.length;
    const sous = o.a ? (o.a.statut === "bloque" ? "bloqué" : !o.a.is_online ? "absent" : o.a.inconnu ? "à identifier" : o.a.liaison?.bande ? X.libBande(o.a) : "") : [n ? `${n} appareil${n > 1 ? "s" : ""}` : "rien de vu", d != null && !X.tel ? `${X.nb(d)} Mb/s` : ""].filter(Boolean).join(" · ");
    e.classList.toggle("absent", o.a ? !o.a.is_online && o.a.statut !== "bloque" : !n);
    e.querySelector("b").textContent = o.nom; e.querySelector("small").textContent = sous;
    e.setAttribute("aria-label", `${o.nom}${sous ? ", " + sous : ""}. Ouvrir`);
    return;
  }
  const pods = o.type === "app" ? o.pods : [o.pod], ds = pods.map(detail).filter(Boolean), m = ds.reduce((s, d) => s + (d.memoire || 0), 0), malade = ds.some((d) => !d.pret);
  e.classList.toggle("alerte", malade);
  /* dans son application, un pod perd le préfixe commun ; un tiret peut couper la ligne */
  const court = o.parent?.type === "app" && o.nom.startsWith(o.espace + "-") ? o.nom.slice(o.espace.length + 1) : o.nom;
  e.querySelector("b").textContent = court.replace(/-/g, "-\u200b");
  const sous = malade ? "pas prêt" : [o.type === "app" ? `${pods.length} pods` : "", m && !(X.tel && o.type === "app") ? mi(m) : ""].filter(Boolean).join(" · ");
  e.querySelector("small").textContent = sous;
  e.setAttribute("aria-label", `${o.nom}${sous ? ", " + sous : ""}. Ouvrir`);
}
/* Les mesures ne sont demandées que tant qu'on est dedans. « lecture » : le serveur les cherche, on
   repasse vite ; « muette » : la source ne répond pas, on le dit et on repasse plus tard. */
let relecture = 0, enLecture = "", relance = false;
async function lire() {
  const p = chemin.findLast((x) => x.type === "noeud" || x.port), o = p, [cle, url, table] = o?.type === "noeud" ? [o.a.k3s.nom, `/api/zoom/noeud/${encodeURIComponent(o.a.k3s.nom)}`, details]
    : p?.port ? [p.port, `/api/zoom/port/${p.port}`, debits] : [];
  clearTimeout(relecture);
  if (!cle || enLecture === cle || (!cible && !u) || document.hidden) return;
  enLecture = cle;
  let etat = "muette";
  try { const v = await api(url); etat = v.etat; table.set(cle, v); }
  catch (e) { table.set(cle, { ...table.get(cle), etat }); }
  enLecture = "";
  existants().forEach((e) => ecrire(e)); montre = ""; X.animer();
  relecture = setTimeout(lire, etat === "lecture" ? 900 : etat === "direct" ? (table === debits ? 300000 : 60000) : (relance = !relance) ? 1500 : 15000);   /* le serveur réessaie au passage : on revient vite voir */
}
document.addEventListener("visibilitychange", () => { if (!document.hidden && cible) lire(); });

/* ---------- la caméra ---------- */
const ancre = (o) => { const { W, H, C, tel } = X; return o.type === "reseau" ? C : o.type === "pod" ? (tel ? [W / 2, 108] : [W * .34, H * .5]) : o.type === "fiche" ? (tel ? [W / 2, 62] : [Math.max(150, (W - 500) / 2), H * .5]) : [W / 2, tel ? H * .5 + 26 : H * .52]; };   /* iPhone : la frise masquée laisse de la place en bas */
function camera() {
  const i = Math.min(Math.floor(u), chemin.length - 1), f = u - i, a = chemin[i], b = chemin[i + 1], pa = ancre(a);
  if (!b || f <= 0) { const k = a.k * PAS ** f; return { k, x: a.x, y: a.y, sx: pa[0], sy: pa[1] }; }
  const g = (PAS ** -f - 1 / PAS) / (1 - 1 / PAS), pb = ancre(b), h = doux(0, 1, f);
  return { k: a.k * PAS ** f, x: b.x + (a.x - b.x) * g, y: b.y + (a.y - b.y) * g, sx: pa[0] + (pb[0] - pa[0]) * h, sy: pa[1] + (pb[1] - pa[1]) * h };
}
let cam = null;
const ecran = (o) => [cam.sx + (o.x - cam.x) * cam.k, cam.sy + (o.y - cam.y) * cam.k];
/* présence à l'écran des enfants du niveau j : ils naissent en approchant, s'effacent quand on les dépasse */
const presence = (j, estChemin) => doux(j - .6, j - .1, u) * (1 - (estChemin ? doux(j + 1.25, j + 1.65, u) : doux(j + .2, j + .6, u)));

function avancer(now) {
  if (!racine) return null;
  const dt = Math.min(50, now - avant || 16) / 1000; avant = now;
  if (X.calme.matches) u = stable; else { u += (cible - u) * (1 - Math.exp(-dt * 8.5)); if (Math.abs(cible - u) < .0008) u = cible; }
  if (u === 0 && cible === 0) { if (cam) { cam = null; ranger(); } return null; }
  cam = camera(); S("#scene").classList.add("dedans"); document.body.classList.add("zoome");
  /* le réseau s'éloigne derrière nous */
  for (const [a, p] of X.P) {
    const e = X.EL.get(a.id); if (!e) continue;
    const ici = chemin[1]?.a === a, soi = chemin[2]?.central, v = ici ? (soi ? 1 : 1 - doux(1.25, 1.65, u)) : 1 - doux(.2, .6, u), [x, y] = ecran({ x: p[0], y: p[1] });
    e.classList.toggle("coeur", ici && u > .5); placer(e, x, y, v, ici ? 1 + (a.box ? .25 : a.k3s ? .35 : .85) * doux(0, 1, u) + (soi ? .3 * doux(1, 2, u) : 0) : 1);
  }
  { const [x, y] = ecran({ x: X.net.px, y: X.net.py }); placer(X.net.e, x, y, 1 - doux(.2, .6, u), 1); }
  for (let j = 1; j < chemin.length; j++) for (const o of chemin[j].enfants || []) {
    if (o.central) continue;
    const e = els.get(o.id), ici = chemin[j + 1] === o, [x, y] = ecran(o);
    e.classList.toggle("coeur", ici && u > j + .5); placer(e, x, y, ici && chemin[j + 2]?.central ? doux(j - .6, j - .1, u) : presence(j, ici), ici ? 1 + (o.type === "pod" ? .7 : o.type === "appareil" ? .85 : .35) * doux(j, j + 1, u) + (chemin[j + 2]?.central ? .3 * doux(j + 1, j + 2, u) : 0) : .5 + .5 * doux(j - .6, j, u));
  }
  const n = Math.round(u), pres = 1 - Math.min(1, Math.abs(u - n) * 3.2);
  habiller(chemin[Math.min(n, chemin.length - 1)], n ? pres : 0);
  return { ...cam, a: 1 - doux(.15, .75, u) };
}
function placer(e, x, y, v, taille) {
  const { W, H } = X, cache = v < .02 || x < -120 || y < -120 || x > W + 120 || y > H + 120;
  if (e.hidden !== cache) e.hidden = cache;
  if (cache) return;
  e.style.setProperty("--x", x + "px"); e.style.setProperty("--y", y + "px"); e.style.setProperty("--t", taille.toFixed(3));
  e.style.opacity = v.toFixed(3); e.style.pointerEvents = v < .6 ? "none" : "";
}
function ranger() {
  fil.hidden = coeur.hidden = volet.hidden = true; montre = ""; chemin = [racine]; accorder();
  S("#scene").classList.remove("dedans"); document.body.classList.remove("zoome");
  for (const a of X.P.keys()) { const e = X.EL.get(a.id); if (e) { e.style.opacity = e.style.pointerEvents = ""; e.style.removeProperty("--t"); e.classList.remove("coeur"); e.hidden = false; } }
  X.net.e.style.opacity = X.net.e.style.pointerEvents = ""; X.net.e.hidden = false;
  X.reposer();
}

/* ---------- ce qui s'écrit au centre et à côté ---------- */
const ecrits = new Map();
function mettre(e, html) { if (ecrits.get(e) !== html) { ecrits.set(e, html); e.innerHTML = html; } }   /* ne touche pas au focus si rien n'a changé */
function habiller(o, v) {
  if (o.id !== montre) { montre = o.id; if (o.type === "pod") ecrirePod(o); else if (o.type !== "reseau" && o.type !== "fiche") ecrireCoeur(o); filer(); }
  const bloc = o.type === "pod" ? volet : coeur, autre = o.type === "pod" ? coeur : volet;
  autre.hidden = true; bloc.hidden = v < .02 || o.type === "reseau" || o.type === "fiche"; bloc.style.opacity = v.toFixed(3); bloc.inert = v < .6;
  coeur.classList.toggle("large", o.type === "port" || o.type === "box"); coeur.classList.toggle("grand", o.type === "appareil");
  if (!bloc.hidden && bloc === coeur) { const [x, y] = ancre(o); coeur.style.transform = `translate(${x}px,${y}px) translate(-50%,0)`; }
}
function filer() {
  const n = Math.min(Math.round(cible), chemin.length - 1);
  fil.hidden = n < 1;
  const h = `<button type="button" class="reculer" aria-label="Revenir au niveau précédent">‹</button>` + chemin.slice(0, n + 1).map((c, i) => i === n ? `<b aria-current="true">${esc(c.nom)}</b>`
    /* petit écran : au-delà de trois marches, celles du milieu se resserrent en « … » ; on lit toujours où l'on est */
    : X.tel && n > 2 && i > 0 && i < n - 1 ? (i === n - 2 ? `<button type="button" data-niveau="${i}" aria-label="${esc(c.nom)}">…</button><i aria-hidden="true">›</i>` : "")
    : `<button type="button" data-niveau="${i}">${esc(c.nom)}</button><i aria-hidden="true">›</i>`).join("");
  mettre(fil, h);
}
const total = (pods) => { const ds = pods.map(detail).filter((d) => d?.memoire != null); return ds.length ? mi(ds.reduce((t, d) => t + d.memoire, 0)) : ""; };
const pluriel = (n, mot) => `${n} ${mot}${n > 1 ? "s" : ""}`;
const boutonFiche = `<button type="button" class="vers-fiche">Sa fiche</button>`;
function ecrireCoeur(o) { mettre(coeur, `<h2>${esc(o.nom)}</h2>` + { app: coeurApp, noeud: coeurNoeud, appareil: coeurAppareil, box: coeurBox, port: coeurPort }[o.type](o)); }
const coeurApp = (o) => `<p>${[pluriel(o.pods.length, "pod"), total(o.pods)].filter(Boolean).join(" · ")}</p>`;
function coeurNoeud(o) {
  const d = details.get(o.a.k3s.nom), m = d?.noeud || {}, l = o.a.liaison, debit = l && X.debitPort(l.interface), lu = m.cpu != null && m.memoire != null;
  return (o.a.k3s.nom !== o.nom ? `<p>${esc(o.a.k3s.nom)}</p>` : "")
    + (lu ? `<p class="mesures"><span class="cpu">CPU <b>${Math.round(m.cpu)} %</b></span><span class="mem">Mémoire <b>${Math.round(m.memoire)} %</b></span></p>`
      : d?.etat === "muette" ? `<p class="manque">CPU et mémoire indisponibles :<br>Prometheus ne répond pas</p>` : d?.etat === "direct" ? `<p>CPU et mémoire non mesurés</p>` : `<p>lecture des mesures…</p>`)
    + ((t) => t.length ? `<p>${t.join(" · ")}</p>` : "")([m.temperature != null && `${Math.round(m.temperature)} °C`, l && esc(X.libPort(l.interface)), debit != null && `${X.nb(debit)} Mb/s`].filter(Boolean))
    + (X.tel && X.H < 400 ? "" : `<p>${pluriel(o.pods.length, "pod")}${m.demarre_s ? ` · allumé depuis ${duree(m.demarre_s)}` : ""}</p>`) + (o.a.pseudo ? "" : boutonFiche);
}
function coeurAppareil({ a }) {
  const l = a.liaison, d = l && X.debitPort(l.interface), n = memePort(a).length, c = X.D.presence.appareils[a.id] || "", sus = [...c].filter((x) => x !== "-").length, vus = [...c].filter((x) => x === "1").length;
  const signal = { excellent: "excellent", very_good: "très bon", good: "bon", fair: "moyen", weak: "faible", very_weak: "très faible" }[l?.signal] || l?.signal;
  return `<p class="etat-app" style="color:${teinteAppareil(a)}">${a.statut === "bloque" ? "Bloqué" : a.inconnu ? "À identifier" : a.is_online ? "En ligne" : "Absent"}${a.is_online ? "" : `, vu ${ilYaPhrase(a.last_seen)}`}</p>`
    + `<p>${!l ? { direct: "Liaison non vue par la Livebox", chargement: "lecture de la liaison…", muette: "Liaison inconnue : Home Assistant ne répond pas" }[X.D.livebox.etat] || "Liaison inconnue" : l.interface.startsWith("vap") ? `${esc(X.libBande(a))}${signal ? ` · signal ${esc(signal)}` : ""}` : `Câble · ${esc(X.libPort(l.interface))}${d != null ? ` · ${X.nb(d)} Mb/s` : ""}`}</p>`
    + (n ? `<p>${l.interface.startsWith("vap") ? "Même Wi-Fi que" : "Port partagé avec"} ${pluriel(n, "appareil")}</p>` : "")
    + `<p>${sus ? `Présent ${Math.round(vus / sus * 100)} % ${X.periode === "7j" ? "sur 7 jours" : "sur 24 h"}` : "Présence : aucun scan"}</p>` + (a.pseudo ? "" : boutonFiche);
}
function coeurBox(o) {
  const L = X.D.livebox, I = L.internet;
  return (L.etat === "direct" ? `<p>${I.lien === false ? "Internet coupé" : I.rx != null && I.tx != null ? `Internet ↓ ${X.nb(I.rx)} ↑ ${X.nb(I.tx)} Mb/s` : "Débit Internet inconnu"}</p>`
    : L.etat === "chargement" ? `<p>lecture des liaisons…</p>` : `<p class="manque">Ports et débits inconnus :<br>${L.etat === "muette" ? "Home Assistant ne répond pas" : "Home Assistant non configuré"}</p>`) + (o.a.pseudo ? "" : boutonFiche);
}
function coeurPort(o) {
  const n = o.relies.length, liste = `<p>${n ? pluriel(n, "appareil") + (o.flou ? " en ligne" : " vu" + (n > 1 ? "s" : "")) : "Aucun appareil vu"}</p>`;
  if (o.flou) return liste + `<p>La Livebox ne dit pas par où ils passent.</p>`;
  if (o.wifi) return liste + `<p>Débit Wi-Fi non mesuré par la Livebox</p>`;
  const d = X.debitPort(o.port), h = debits.get(o.port), v = (h?.cases || []).filter((x) => x != null), max = Math.max(...v), i = h?.cases?.lastIndexOf(max);
  return (d != null ? `<p class="mesures"><span class="mem"><b>${X.nb(d)} Mb/s</b> en ce moment</span></p>` : "") + liste
    + (v.length ? `<p>24 h : ${max < .1 ? "rien ne passe" : `pointe à ${X.nb(max)} Mb/s vers ${new Date(Date.now() - (96 - i) * 900000).getHours()} h`}</p>`
      : h?.etat === "muette" ? `<p class="manque">24 h : Home Assistant ne répond pas</p>` : h?.etat === "direct" ? `<p>24 h : pas d'historique</p>` : `<p>lecture des 24 h…</p>`);
}
function ecrirePod(o) {
  const d = detail(o.pod), sans = muette(o.pod.noeud) ? "Prometheus ne répond pas" : details.get(o.pod.noeud)?.etat === "direct" ? "non mesurée" : "lecture…", lignes = d ? [
    ["Mémoire", d.memoire == null ? sans + (d.limite ? ` (limite ${mi(d.limite)})` : "") : mi(d.memoire) + (d.limite ? ` sur ${mi(d.limite)}` : ", sans limite")],
    ["CPU", d.cpu == null ? sans.replace("mesurée", "mesuré") : `${(d.cpu / 10).toFixed(1).replace(".", ",")} % d'un cœur`],
    ["Redémarrages", d.redemarrages || "aucun"], ...(d.depuis ? [["En place depuis", duree((Date.now() - new Date(d.depuis)) / 1000)]] : []),
    ["Conteneurs", (d.conteneurs || []).join(", ") || "—"], ["Espace", d.namespace], ["Pod", d.nom]] : [], role = roleDe(o.pod);
  mettre(volet, `<h2>${esc(o.nom)}</h2>${role ? `<p class="role">${esc(role)}</p>` : ""}`
    + (d ? `<p class="etat-pod ${d.pret ? "" : "mal"}"><i></i>${d.pret ? "En marche" : "Pas prêt"}</p><dl>${lignes.map(([a, b]) => `<dt>${a}</dt><dd>${esc(b)}</dd>`).join("")}</dl>`
      : muette(o.pod.noeud) ? `<p class="manque">Laneyes n'a pas pu lire ce pod. Nouvel essai dans quelques secondes.</p>` : `<p>lecture…</p>`)
    + (d?.site ? `<a class="btn btn-primaire" href="https://${esc(d.site)}" target="_blank" rel="noopener">Ouvrir ${esc(d.site)}</a>` : ""));
  volet.style.setProperty("--c", couleur(o));
}

/* ---------- dessin ---------- */
function arc(g, x, y, r, part, coul, v, l) {
  g.lineCap = "round"; g.lineWidth = l;
  g.beginPath(); g.arc(x, y, r, 0, 6.2832); g.strokeStyle = `rgba(150,230,220,${.12 * v})`; g.stroke();
  if (part > 0) { g.beginPath(); g.arc(x, y, r, -Math.PI / 2, -Math.PI / 2 + 6.2832 * Math.min(1, part) * doux(0, 1, v)); g.strokeStyle = coul; g.globalAlpha = v; g.stroke(); g.globalAlpha = 1; }
  g.lineCap = "butt";
}
/* un tour = 24 h, qui finit maintenant, en haut */
function tour(g, x, y, r, valeurs, dessin) {
  const n = valeurs.length, pas = 6.2832 / n;
  for (let i = 0; i < n; i++) { const [h, c, v] = dessin(valeurs[i]); if (!v) continue;
    const a = -Math.PI / 2 + i * pas + pas * .15; g.globalAlpha = v; g.strokeStyle = c; g.lineWidth = h; g.beginPath(); g.arc(x, y, r + h / 2, a, a + pas * .7); g.stroke(); }
  g.globalAlpha = 1;
}
/* au niveau du réseau, chaque nœud laisse déjà deviner ce qu'il contient */
function graines(g, t) {
  if (!racine) return;
  const v = 1 - doux(.05, .5, u);
  for (const n of racine.enfants) {
    if (n.type !== "noeud") continue;
    const ici = chemin[1] === n, w = ici ? 1 - doux(.4, .9, u) : v; if (w < .02) continue;
    const [x, y] = cam ? ecran(n) : [n.x, n.y], k = cam ? cam.k / PAS : 1 / PAS;
    n.enfants.forEach((e, i) => { g.globalAlpha = w * (.55 + .25 * Math.sin(t * 1.4 + i)); g.fillStyle = X.teinte(e.espace); g.beginPath();
      g.arc(x + e.dx * k, y + e.dy * k, (e.type === "app" ? 2.4 : 1.7) * Math.min(3, k * PAS), 0, 6.2832); g.fill(); });
  }
  g.globalAlpha = 1;
}
function peindre(g, t) {
  graines(g, t);
  if (!cam) return;
  const { tel } = X;
  for (let j = 1; j < chemin.length; j++) {
    const o = chemin[j], v = presence(j, false), [x, y] = ecran(o), e = cam.k / o.k;
    const autour = (o.enfants || []).filter((c) => !c.central);
    if (autour.length && v > .02) {
      g.lineWidth = 1; g.strokeStyle = `rgba(150,230,220,${.16 * v})`; g.beginPath(); g.ellipse(x, y, o.A * e, o.B * e, 0, 0, 6.2832); g.stroke();
      g.strokeStyle = `rgba(95,242,196,${.55 * v})`; g.lineWidth = 1.5; g.beginPath(); g.ellipse(x, y, o.A * e, o.B * e, 0, t * .22, t * .22 + .5); g.stroke();
      for (const c of autour) {
        const [cx, cy] = ecran(c), a = Math.atan2(cy - y, cx - x), r = (tel ? 58 : 78) * Math.min(1, e);
        g.strokeStyle = couleur(c); g.globalAlpha = .3 * v; g.beginPath(); g.moveTo(x + Math.cos(a) * r, y + Math.sin(a) * r); g.lineTo(cx, cy); g.stroke();
        /* les pods d'une application se voient déjà autour d'elle */
        if (c.enfants?.length) c.enfants.forEach((p, i) => { const q = i / c.enfants.length * 6.2832 + t * .3, R = tel ? 27 : 32; g.globalAlpha = v; g.fillStyle = couleur(p); g.beginPath(); g.arc(cx + Math.cos(q) * R, cy + Math.sin(q) * R, tel ? 2.2 : 2.8, 0, 6.2832); g.fill(); });
        g.globalAlpha = 1;
      }
    }
    const w = 1 - Math.min(1, Math.abs(u - j) * 2.4);
    if (w <= 0) continue;
    if (o.type === "appareil") tour(g, x, y, 60, X.D.presence.appareils[o.a.id] || "", (c) => c === "1" ? [tel ? 6 : 8, teinteAppareil(o.a), .85 * w] : c === "0" ? [2, "#7d9198", .4 * w] : [1, "#7d9198", .2 * w]);
    if (o.type === "box") { g.lineWidth = 2; g.strokeStyle = "#5ff2c4";
      [[50, .5, 1.6], [50, .5 + 3.1416, 1.6], [57, -.35, .9], [57, 2.2, 1.3], [57, -.35 + 3.1416, .5]].forEach(([R, d, l], i) => { g.globalAlpha = (i < 2 ? .9 : .45) * w; const a = d * 1 + t * (i < 2 ? .35 : -.22); g.beginPath(); g.arc(x, y, R, a, a + l); g.stroke(); }); g.globalAlpha = 1; }
    if (o.port && debits.get(o.port)?.cases?.length) { const cs = debits.get(o.port).cases, max = Math.max(1, ...cs); tour(g, x, y, tel ? 40 : 47, cs, (c) => c == null ? [1, "#7d9198", .2 * w] : [1.5 + Math.sqrt(c / max) * (tel ? 15 : 24), "#5ff2c4", .8 * w]); }
    if (o.type === "noeud") { const m = details.get(o.a.k3s.nom)?.noeud; arc(g, x, y, tel ? 38 : 45, (m?.cpu || 0) / 100, "#7fa8ff", w, 4); arc(g, x, y, tel ? 45 : 53, (m?.memoire || 0) / 100, "#5ff2c4", w, 4); }
    if (o.type === "pod") {
      const d = detail(o.pod), R = tel ? 50 : 118; arc(g, x, y, R, d?.limite && d.memoire ? d.memoire / d.limite : 0, X.teinte(o.espace), w, tel ? 4 : 6);
      g.strokeStyle = X.teinte(o.espace); g.lineWidth = 1; g.setLineDash([2, 8]); g.lineDashOffset = -t * 9; g.globalAlpha = .5 * w; g.beginPath(); g.arc(x, y, R * 1.2, 0, 6.2832); g.stroke(); g.setLineDash([]); g.globalAlpha = 1;
    }
  }
}

/* ---------- se déplacer ---------- */
function aller(niveau, clavier = false) {
  niveau = Math.max(0, Math.min(chemin.length - 1, niveau));
  if (niveau > 0 && !X.direct()) S("#direct").click();   /* le détail montre maintenant, pas hier */
  const quitte = chemin[niveau + 1], la = chemin[niveau];
  cible = stable = niveau; dernierBouge = performance.now(); filer(); lire();
  if (la.type === "fiche") montrerFiche(la); else if (ouverte) { ouverte = null; if (etat.fiche) fermerFiche(); }
  if (X.calme.matches) [S("#toile"), S("#noeuds"), couche].forEach((e) => e.animate([{ opacity: 0 }, { opacity: 1 }], 220));
  dit.textContent = niveau ? `${chemin[niveau].nom}, niveau ${niveau}` : "Réseau";
  X.animer();
  /* au clavier : en descendant, sur « retour » ; en remontant, sur l'objet qu'on vient de quitter */
  if (clavier && la.type !== "fiche") setTimeout(() => ((quitte?.central ? coeur.querySelector(".vers-fiche") : quitte && (niveau ? els.get(quitte.id) : X.EL.get(quitte.a.id))) || fil.querySelector(".reculer"))?.focus(), X.calme.matches ? 60 : 650);
}
/* Le dernier niveau d'un appareil est sa fiche : mêmes gestes, mêmes confirmations qu'ailleurs. */
let ouverte = null;
async function montrerFiche(o) {
  ouverte = o; await ouvrirFiche(o.a.id);
  if (ouverte !== o && etat.fiche?.id === o.a.id) fermerFiche();   /* reculé avant l'ouverture */
  else if (ouverte === o && !etat.fiche) remonter();               /* la fiche n'a pas pu s'ouvrir */
}
new MutationObserver(() => { if (S("#fiche").hidden && ouverte && chemin[stable]?.type === "fiche") { ouverte = null; remonter(true); } }).observe(S("#fiche"), { attributes: true, attributeFilter: ["hidden"] });
function viser(o) {
  if (o.type === "prise") o = o.parent.enfants.find((e) => e.central) || o.parent;
  const n = chemin.indexOf(o.parent);
  if (n < 0) return null;
  if (o.relu) ouvrirContenu(o);
  if (chemin[n + 1] !== o) { chemin = chemin.slice(0, n + 1).concat(o); accorder(); }
  return o;
}
function descendre(o, clavier = document.activeElement?.matches(":focus-visible")) {
  if ((performance.now() - dernierBouge < 260 && !clavier) || pince) return;   /* second clic d'un double-clic, fin d'un pincement */
  /* toucher l'objet déjà au centre, c'est aller plus près : sa fiche, ou le bout du chemin */
  if (o === chemin[stable]) { o = o.enfants?.find((e) => e.central); if (!o) return bout(); }
  const but = viser(o); if (but) aller(chemin.indexOf(but), clavier);
}
const fin = document.createElement("p"); fin.id = "bout"; fin.hidden = true; fin.setAttribute("role", "status"); S("#scene").append(fin);
let finMinuteur = 0;
function bout() { fin.textContent = "Tu es au plus près : il n'y a rien de plus à ouvrir ici."; fin.hidden = false; clearTimeout(finMinuteur); finMinuteur = setTimeout(() => { fin.hidden = true; }, 2400); }
const remonter = (clavier) => aller(Math.round(cible) - 1, clavier);
/* l'objet à ouvrir sous le pointeur, au niveau où l'on se trouve */
function sousPointeur(x, y) {
  const o = chemin[stable], liste = (o?.enfants || []).map((e) => [e, Math.hypot(...(cam ? ecran(e) : [e.x, e.y]).map((v, i) => v - [x, y][i]))]).sort((a, b) => a[1] - b[1]);
  if (!liste.length) return null;
  if (o.type === "appareil") return o.enfants.find((e) => e.central) || null;
  return liste[0][0];
}
function pousser(du, x, y) {
  if (du > 0 && u < stable + .12 && cible <= stable + .12) {
    const o = sousPointeur(x, y);
    if (o) viser(o);
  }
  cible = Math.max(0, Math.min(chemin.length - 1 + (chemin.at(-1).enfants?.length ? 0 : .1), stable + 1, cible + du)); cible = Math.max(cible, stable - 1);
  clearTimeout(minuteur); X.animer();
}
function caler() { const d = cible - stable; if (d > .04 && stable === chemin.length - 1 && !chemin[stable].enfants?.length) bout(); aller(d > .1 ? stable + 1 : d < -.1 ? stable - 1 : stable); }
const scene = S("#scene"), ou = (e) => { const r = scene.getBoundingClientRect(); return [e.clientX - r.left, e.clientY - r.top]; };
/* Un geste = un niveau. Un geste de molette dure tant que ses crans (ou l'élan du pavé tactile) se suivent
   à moins de SILENCE ms ; une fois le niveau changé, le reste du geste et tout le trajet sont ignorés. */
const SILENCE = 320;
let dernierCran = -1e9, depense = false;
scene.addEventListener("wheel", (e) => {
  if (e.target.closest("#volet") && !e.ctrlKey && volet.scrollHeight > volet.clientHeight + 2) return;
  e.preventDefault();
  const now = performance.now();
  if (now - dernierCran > SILENCE) depense = false;
  dernierCran = now;
  if (!depense && Math.abs(u - stable) > .05 && cible === stable) depense = true;   /* le trajet précédent n'est pas fini */
  if (depense) return;
  pousser(-e.deltaY * (e.deltaMode ? 33 : 1) * (e.ctrlKey ? .012 : .0024), ...ou(e));
  if (Math.abs(cible - stable) >= .999) { depense = true; caler(); return; }
  minuteur = setTimeout(() => { depense = true; caler(); }, 170);
}, { passive: false });
/* Le pincement s'écoute sur toute la page : la fiche est une fenêtre posée par-dessus la carte, et un doigt
   peut tomber sur le bandeau. Un seul doigt n'est jamais retenu : les panneaux défilent comme d'habitude. */
let pince = null, pinceFin = 0;
const F = S("#fiche"), surCarte = () => !scene.closest("[hidden]") && !document.querySelector("dialog[open]");
const ficheOuverte = () => !F.hidden && cible > 0;
const ecart = (t) => Math.hypot(t[0].clientX - t[1].clientX, t[0].clientY - t[1].clientY);
const retenir = (e) => { if (e.cancelable) e.preventDefault(); };   /* Safari ne laisse plus rien annuler une fois le défilement commencé */
document.addEventListener("touchstart", (e) => {
  if (e.touches.length !== 2 || !surCarte() || (!F.hidden && !ficheOuverte())) return;
  retenir(e); clearTimeout(minuteur); clearTimeout(pinceFin);   /* un pincement enchaîné ne se fait plus effacer par la fin du précédent */
  const [a, b] = [ou(e.touches[0]), ou(e.touches[1])]; pince = { d: ecart(e.touches), c: cible, x: (a[0] + b[0]) / 2, y: (a[1] + b[1]) / 2, fiche: ficheOuverte(), r: 1 };
}, { passive: false });
document.addEventListener("touchmove", (e) => {
  if (!pince || e.touches.length !== 2) return;
  retenir(e); pince.r = ecart(e.touches) / pince.d;
  if (pince.fiche) { const r = Math.max(.7, Math.min(1, pince.r)); F.style.transform = `scale(${r})`; F.style.opacity = String(1 - (1 - r) * 1.6); return; }
  pousser(pince.c + Math.log2(pince.r) * .95 - cible, pince.x, pince.y);
}, { passive: false });
const lacher = (e) => {
  if (!pince || e.touches.length >= 2) return;
  if (pince.fiche) { F.style.transform = F.style.opacity = ""; if (pince.r < .87 && !F.hidden) fermerFiche(); } else caler();
  clearTimeout(pinceFin); pinceFin = setTimeout(() => { pince = null; }, 120);
};
document.addEventListener("touchend", lacher); document.addEventListener("touchcancel", lacher);
["gesturestart", "gesturechange"].forEach((n) => document.addEventListener(n, (e) => { if (surCarte() && (F.hidden || ficheOuverte())) e.preventDefault(); }, { passive: false }));
/* Molette fiche ouverte : sur la fiche elle défile ; à côté d'elle, ou en pinçant un pavé tactile, on recule. */
document.addEventListener("wheel", (e) => {
  if (!ficheOuverte() || !surCarte() || !(e.ctrlKey || e.target.closest("#voile"))) return;
  e.preventDefault();
  const now = performance.now(); if (now - dernierCran > SILENCE) depense = false; dernierCran = now;
  if (!depense && e.deltaY > 0) { depense = true; fermerFiche(); }
}, { passive: false });
fil.onclick = (e) => { const b = e.target.closest("button"); if (!b) return; const c = e.detail === 0; if (b.classList.contains("reculer")) remonter(c); else aller(+b.dataset.niveau, c); };
coeur.onclick = (e) => {
  if (!e.target.closest(".vers-fiche")) return;
  const o = chemin[stable], c = o?.enfants?.find((x) => x.central);
  if (c) descendre(c, e.detail === 0); else if (o?.a) ouvrirFiche(o.a.id);
};
/* en capture : la fiche ouverte garde sa propre touche Échap, une seule marche à la fois */
document.addEventListener("keydown", (e) => { if (e.key === "Escape" && cible > 0 && !scene.closest("[hidden]") && S("#fiche").hidden && !document.querySelector("dialog[open]")) { e.preventDefault(); e.stopPropagation(); remonter(true); } }, true);

return { avancer, peindre, construire, ouvrir: (a) => { const o = racine?.enfants.find((n) => n.a === a); if (o) descendre(o); return !!o; }, etat: () => ({ u, cible, stable, chemin: chemin.map((c) => c.nom) }) };
})();
