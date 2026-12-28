/* Laneyes — zoom dans l'hologramme. La caméra va d'un objet à ce qu'il contient : réseau, nœud,
   application, pod. `u` est la profondeur (0 = réseau, 1 = nœud…) ; entre deux entiers, on voyage.
   Le voyage est un vrai zoom vers un point fixe, et se cale toujours sur un niveau : on ne se perd pas. */
"use strict";
window.Zoom = (() => {
const X = window.CarteScene, S = (q) => document.querySelector(q), PAS = 7;
const ROLES = {
  homeassistant: "La domotique de la maison", homefonta: "Le site home-fonta.fr", "famille-fonta": "L'arbre généalogique de la famille",
  coredns: "Les noms des services du cluster", "metrics-server": "Mesure le CPU et la mémoire des pods", "sealed-secrets-controller": "Déchiffre les secrets rangés dans Git",
  loki: "Garde les journaux du cluster", promtail: "Envoie les journaux du nœud à Loki", "loki-canary": "Vérifie que Loki reçoit bien les journaux",
  suwayomi: "La bibliothèque de mangas", kavita: "La lecture des mangas", autobrr: "Surveille les annonces de sorties", overseerr: "Les demandes de films et de séries", ntfy: "Envoie les alertes sur le téléphone",
  "jellyfin-exporter": "Mesure la médiathèque Jellyfin, qui tourne sur le NAS", "node-exporter": "Mesure la santé du nœud", "snmp-exporter": "Mesure la santé du NAS",
  reflector: "Recopie le certificat du site partout où il sert", controller: "La porte d'entrée des sites", redis: "La mémoire rapide d'ArgoCD", dex: "La connexion à ArgoCD",
  "argocd-server": "L'interface d'ArgoCD", "argocd-application-controller": "Applique au cluster ce qui est dans Git", "argocd-applicationset-controller": "Génère les applications d'ArgoCD", "argocd-repo-server": "Lit le dépôt Git", "argocd-notifications-controller": "Prévient des déploiements",
  "cert-manager-controller": "Renouvelle les certificats des sites", "cert-manager-cainjector": "Distribue les certificats internes", "cert-manager-webhook": "Contrôle les demandes de certificat",
  gateway: "La passerelle web du salon ARNrc", ircd: "Le serveur du salon ARNrc", laneyes: "Cette page", pihole: "Le DNS et le blocage des publicités", grafana: "Les tableaux de bord", prometheus: "Garde les mesures du cluster", ghost: "Le blog", mysql: "La base de données",
};
const ICONE_APP = '<svg viewBox="0 0 24 24" aria-hidden="true"><path d="M12 3l7.5 4.3v9.4L12 21l-7.5-4.3V7.3zM4.7 7.4L12 11.6l7.3-4.2M12 11.6V21"/></svg>';
const ICONE_POD = '<svg viewBox="0 0 24 24" aria-hidden="true"><path d="M12 3.5l7.4 4.2v8.6L12 20.5l-7.4-4.2V7.7z"/><circle cx="12" cy="12" r="2.6"/></svg>';
const doux = (a, b, v) => { const t = Math.max(0, Math.min(1, (v - a) / (b - a))); return t * t * (3 - 2 * t); };
const mi = (v) => v == null ? "" : v >= 1000 ? `${(v / 1024).toFixed(1).replace(".", ",")} Gi` : `${v} Mi`;
const duree = (s) => s < 5400 ? `${Math.round(s / 60)} min` : s < 172800 ? `${Math.round(s / 3600)} h` : `${Math.round(s / 86400)} j`;

let racine = null, chemin = [], u = 0, cible = 0, stable = 0, avant = 0, minuteur = 0, dernierBouge = 0, montre = "";
const details = new Map(), els = new Map();   /* détails lus par nœud ; éléments HTML par identifiant */
const couche = document.createElement("div"); couche.id = "zoom"; S("#noeuds").after(couche);
const fil = document.createElement("nav"); fil.id = "fil"; fil.setAttribute("aria-label", "Niveau de zoom"); fil.hidden = true;
const coeur = document.createElement("div"); coeur.id = "coeur"; coeur.hidden = true;
const volet = document.createElement("section"); volet.id = "volet"; volet.hidden = true;
const dit = document.createElement("p"); dit.className = "sr"; dit.setAttribute("aria-live", "polite");
couche.after(coeur, volet, fil, dit);

/* ---------- l'arbre ---------- */
const detail = (pod) => details.get(pod.noeud)?.pods?.find((d) => d.nom === pod.nom);
function disposer(parent, enfants, petit) {
  /* à intervalles égaux sur une ellipse, en pixels d'écran au niveau du parent */
  const { W, H, tel } = X, k = petit ? .74 : 1, A = (tel ? W / 2 - 47 : Math.min(W * .37, 600)) * k, B = (tel ? H * .5 - 74 : H * .5 - 84) * k, N = 360, n = enfants.length;
  const pt = (i) => { const a = -Math.PI / 2 + i / N * 2 * Math.PI; return [Math.cos(a) * A, Math.sin(a) * B]; }, long = [0];
  for (let i = 1; i <= N; i++) { const p = pt(i), q = pt(i - 1); long.push(long[i - 1] + Math.hypot(p[0] - q[0], p[1] - q[1])); }
  enfants.forEach((e, i) => { const l = (i + (n % 2 ? 0 : .5)) / n * long[N], [dx, dy] = pt(long.findIndex((v) => v >= l - 1e-6));
    Object.assign(e, { parent, dx, dy, k: parent.k * PAS, x: parent.x + dx / parent.k, y: parent.y + dy / parent.k }); });
  parent.enfants = enfants; parent.A = A; parent.B = B;
}
function construire() {
  const { D, APP, P, C } = X;
  racine = { id: "reseau", type: "reseau", nom: "Réseau", x: C[0], y: C[1], k: 1, enfants: [] };
  for (const a of APP.filter((x) => x.k3s && P.has(x))) {
    const p = P.get(a), n = { id: "n:" + a.k3s.nom, type: "noeud", nom: a.nom, a, parent: racine, x: p[0], y: p[1], k: PAS };
    racine.enfants.push(n);
    const espaces = {};
    D.cluster.pods.filter((x) => x.noeud === a.k3s.nom).forEach((x) => (espaces[x.namespace] ||= []).push(x));
    const pod = (x) => ({ id: `p:${x.namespace}/${x.nom}`, type: "pod", nom: x.app || x.nom, pod: x, espace: x.namespace });
    /* une application d'un seul pod s'ouvre directement sur lui */
    disposer(n, Object.keys(espaces).sort().map((e) => espaces[e].length === 1 ? pod(espaces[e][0]) : { id: `e:${a.k3s.nom}/${e}`, type: "app", nom: e, espace: e, pods: espaces[e] }));
    n.enfants.filter((e) => e.type === "app").forEach((e) => disposer(e, e.pods.map(pod), true));
  }
  /* on garde le chemin ouvert ; un objet disparu nous ramène à son parent */
  const neuf = [racine];
  for (const c of chemin.slice(1)) { const t = neuf.at(-1).enfants?.find((e) => e.id === c.id); if (!t) break; neuf.push(t); }
  chemin = neuf;
  const fond = chemin.length - 1;
  if (cible > fond) { cible = stable = fond; }
  if (u > fond) u = fond;
  accorder();
}
const existants = () => chemin.slice(1).flatMap((c) => c.enfants || []);
function accorder() {
  /* seuls les objets du chemin ouvert ont un élément à l'écran */
  const utiles = new Map(existants().map((e) => [e.id, e]));
  for (const [id, e] of els) if (!utiles.has(id)) { e.remove(); els.delete(id); }
  for (const [id, o] of utiles) {
    let e = els.get(id);
    if (!e) {
      e = document.createElement("button"); e.type = "button"; e.className = o.parent.type === "app" ? "n z seul" : "n z"; e.hidden = true; e.style.setProperty("--d", `-${(Math.random() * 6).toFixed(2)}s`);
      e.innerHTML = `<span class="l">${o.type === "app" ? ICONE_APP : ICONE_POD}</span><b></b><small></small>`;
      couche.append(e); els.set(id, e);
    }
    e.onclick = () => descendre(o);
    e.style.setProperty("--c", X.teinte(o.espace));
    ecrire(o, e);
  }
}
function ecrire(o, e = els.get(o.id)) {
  if (!e) return;
  const pods = o.type === "app" ? o.pods : [o.pod], ds = pods.map(detail).filter(Boolean), m = ds.reduce((s, d) => s + (d.memoire || 0), 0), malade = ds.some((d) => !d.pret);
  e.classList.toggle("alerte", malade);
  /* dans son application, un pod perd le préfixe commun ; un tiret peut couper la ligne */
  const court = o.parent?.type === "app" && o.nom.startsWith(o.espace + "-") ? o.nom.slice(o.espace.length + 1) : o.nom;
  e.querySelector("b").textContent = court.replace(/-/g, "-\u200b");
  const sous = malade ? "pas prêt" : [o.type === "app" ? `${pods.length} pods` : "", ds.length && !(X.tel && o.type === "app") ? mi(m) : ""].filter(Boolean).join(" · ");
  e.querySelector("small").textContent = sous || "…";
  e.setAttribute("aria-label", `${o.nom}${sous ? ", " + sous : ""}. Ouvrir`);
}
async function lire(noeud) {
  if (details.has(noeud)) return;
  details.set(noeud, null);
  try { details.set(noeud, await api(`/api/zoom?noeud=${encodeURIComponent(noeud)}`)); } catch (e) { details.delete(noeud); }
  existants().forEach((o) => ecrire(o)); montre = ""; X.animer();
}

/* ---------- la caméra ---------- */
const ancre = (o) => { const { W, H, C, tel } = X; return o.type === "reseau" ? C : o.type === "pod" ? (tel ? [W / 2, 108] : [W * .34, H * .5]) : [W / 2, H * (tel ? .5 : .52)]; };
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
  if (X.calme.matches) u = cible; else { u += (cible - u) * (1 - Math.exp(-dt * 8.5)); if (Math.abs(cible - u) < .0008) u = cible; }
  if (u === 0 && cible === 0) { if (cam) { cam = null; ranger(); } return null; }
  cam = camera(); S("#scene").classList.add("dedans"); document.body.classList.add("zoome");
  /* le réseau s'éloigne derrière nous */
  for (const [a, p] of X.P) {
    const e = X.EL.get(a.id); if (!e) continue;
    const ici = chemin[1]?.a === a, v = ici ? 1 - doux(1.25, 1.65, u) : 1 - doux(.2, .6, u), [x, y] = ecran({ x: p[0], y: p[1] });
    e.classList.toggle("coeur", ici && u > .5); placer(e, x, y, v, ici ? 1 + .35 * doux(0, 1, u) : 1);
  }
  { const [x, y] = ecran({ x: X.net.px, y: X.net.py }); placer(X.net.e, x, y, 1 - doux(.2, .6, u), 1); }
  for (let j = 1; j < chemin.length; j++) for (const o of chemin[j].enfants || []) {
    const e = els.get(o.id), ici = chemin[j + 1] === o, [x, y] = ecran(o);
    e.classList.toggle("coeur", ici && u > j + .5); placer(e, x, y, presence(j, ici), ici ? 1 + (o.type === "pod" ? .7 : .35) * doux(j, j + 1, u) : .5 + .5 * doux(j - .6, j, u));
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
function habiller(o, v) {
  const cle = o.id + "|" + !!(o.a ? details.get(o.a.k3s.nom) : details.get(chemin[1]?.a.k3s.nom));
  if (cle !== montre) { montre = cle; if (o.type === "pod") ecrirePod(o); else if (o.type !== "reseau") ecrireCoeur(o); filer(); }
  const bloc = o.type === "pod" ? volet : coeur, autre = o.type === "pod" ? coeur : volet;
  autre.hidden = true; bloc.hidden = v < .02 || o.type === "reseau"; bloc.style.opacity = v.toFixed(3); bloc.inert = v < .6;
  if (!bloc.hidden && bloc === coeur) { const [x, y] = ancre(o); coeur.style.transform = `translate(${x}px,${y}px) translate(-50%,0)`; }
}
function filer() {
  const n = Math.min(Math.round(cible), chemin.length - 1);
  fil.hidden = n < 1;
  fil.innerHTML = `<button type="button" class="reculer" aria-label="Revenir au niveau précédent">‹</button>` + chemin.slice(0, n + 1).map((c, i) => i === n ? `<b aria-current="true">${esc(c.nom)}</b>` : `<button type="button" data-niveau="${i}">${esc(c.nom)}</button><i aria-hidden="true">›</i>`).join("");
}
function ecrireCoeur(o) {
  if (o.type === "app") {
    const ds = o.pods.map(detail).filter(Boolean);
    coeur.innerHTML = `<h2>${esc(o.nom)}</h2><p>${o.pods.length} pods${ds.length ? " · " + mi(ds.reduce((s, d) => s + (d.memoire || 0), 0)) : ""}</p>`;
    return;
  }
  const d = details.get(o.a.k3s.nom), m = d?.noeud, l = o.a.liaison, debit = l && X.debitPort(l.interface);
  coeur.innerHTML = `<h2>${esc(o.nom)}</h2>${o.a.k3s.nom !== o.nom ? `<p>${esc(o.a.k3s.nom)}</p>` : ""}`
    + (m ? `<p class="mesures"><span class="cpu">CPU <b>${Math.round(m.cpu)} %</b></span><span class="mem">Mémoire <b>${Math.round(m.memoire)} %</b></span></p>` : `<p>lecture…</p>`)
    + (l ? `<p>${esc(X.libPort(l.interface))}${debit != null ? ` · ${X.nb(debit)} Mb/s` : ""}</p>` : "")
    + `<p>${X.D.cluster.pods.filter((p) => p.noeud === o.a.k3s.nom).length} pods${m ? ` · allumé depuis ${duree(m.demarre_s)}` : ""}</p>`
    + (o.a.pseudo ? "" : `<button type="button" class="vers-fiche" data-fiche="${o.a.id}">Sa fiche</button>`);
}
function ecrirePod(o) {
  const d = detail(o.pod), lignes = d ? [
    ["Mémoire", d.memoire == null ? "non mesurée" : mi(d.memoire) + (d.limite ? ` sur ${mi(d.limite)}` : ", sans limite")],
    ["CPU", d.cpu == null ? "non mesuré" : `${(d.cpu / 10).toFixed(1).replace(".", ",")} % d'un cœur`],
    ["Redémarrages", d.redemarrages || "aucun"], ["En place depuis", duree((Date.now() - new Date(d.depuis)) / 1000)],
    ["Conteneurs", d.conteneurs.join(", ")], ["Espace", d.espace], ["Pod", d.nom]] : [];
  volet.innerHTML = `<h2>${esc(o.nom)}</h2><p class="role">${esc(ROLES[o.nom] || "Rôle pas encore décrit")}</p>`
    + (d ? `<p class="etat-pod ${d.pret ? "" : "mal"}"><i></i>${d.pret ? "En marche" : "Pas prêt"}</p><dl>${lignes.map(([a, b]) => `<dt>${a}</dt><dd>${esc(b)}</dd>`).join("")}</dl>` : `<p>lecture…</p>`)
    + (d?.site ? `<a class="btn btn-primaire" href="https://${esc(d.site)}" target="_blank" rel="noopener">Ouvrir ${esc(d.site)}</a>` : "");
  volet.style.setProperty("--c", X.teinte(o.espace));
}

/* ---------- dessin ---------- */
function arc(g, x, y, r, part, coul, v, l) {
  g.lineCap = "round"; g.lineWidth = l;
  g.beginPath(); g.arc(x, y, r, 0, 6.2832); g.strokeStyle = `rgba(150,230,220,${.12 * v})`; g.stroke();
  if (part > 0) { g.beginPath(); g.arc(x, y, r, -Math.PI / 2, -Math.PI / 2 + 6.2832 * Math.min(1, part) * doux(0, 1, v)); g.strokeStyle = coul; g.globalAlpha = v; g.stroke(); g.globalAlpha = 1; }
  g.lineCap = "butt";
}
/* au niveau du réseau, chaque nœud laisse déjà deviner ce qu'il contient */
function graines(g, t) {
  if (!racine) return;
  const v = 1 - doux(.05, .5, u);
  for (const n of racine.enfants) {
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
    if (o.enfants?.length && v > .02) {
      g.lineWidth = 1; g.strokeStyle = `rgba(150,230,220,${.16 * v})`; g.beginPath(); g.ellipse(x, y, o.A * e, o.B * e, 0, 0, 6.2832); g.stroke();
      g.strokeStyle = `rgba(95,242,196,${.55 * v})`; g.lineWidth = 1.5; g.beginPath(); g.ellipse(x, y, o.A * e, o.B * e, 0, t * .22, t * .22 + .5); g.stroke();
      for (const c of o.enfants) {
        const [cx, cy] = ecran(c), a = Math.atan2(cy - y, cx - x), r = (tel ? 58 : 78) * Math.min(1, e);
        g.strokeStyle = X.teinte(c.espace); g.globalAlpha = .3 * v; g.beginPath(); g.moveTo(x + Math.cos(a) * r, y + Math.sin(a) * r); g.lineTo(cx, cy); g.stroke();
        /* les pods d'une application se voient déjà autour d'elle */
        if (c.type === "app") c.enfants.forEach((p, i) => { const q = i / c.enfants.length * 6.2832 + t * .3, R = tel ? 27 : 32; g.globalAlpha = v; g.fillStyle = X.teinte(c.espace); g.beginPath(); g.arc(cx + Math.cos(q) * R, cy + Math.sin(q) * R, tel ? 2.2 : 2.8, 0, 6.2832); g.fill(); });
        g.globalAlpha = 1;
      }
    }
    const w = 1 - Math.min(1, Math.abs(u - j) * 2.4);
    if (w <= 0) continue;
    if (o.type === "noeud") { const m = details.get(o.a.k3s.nom)?.noeud; arc(g, x, y, tel ? 38 : 45, m ? m.cpu / 100 : 0, "#7fa8ff", w, 4); arc(g, x, y, tel ? 45 : 53, m ? m.memoire / 100 : 0, "#5ff2c4", w, 4); }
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
  cible = stable = niveau; dernierBouge = performance.now(); filer();
  if (X.calme.matches) [S("#toile"), S("#noeuds"), couche].forEach((e) => e.animate([{ opacity: 0 }, { opacity: 1 }], 220));
  dit.textContent = niveau ? `${chemin[niveau].nom}, niveau ${niveau}` : "Réseau";
  X.animer();
  if (clavier) setTimeout(() => (niveau ? fil.querySelector(".reculer") : X.EL.get(X.APP.find((a) => a.k3s)?.id))?.focus(), 650);
}
function viser(o) {
  const n = chemin.indexOf(o.parent);
  if (n < 0) return false;
  if (chemin[n + 1] !== o) { chemin = chemin.slice(0, n + 1).concat(o); accorder(); }
  if (o.type === "noeud") lire(o.a.k3s.nom);
  return true;
}
function descendre(o, clavier = document.activeElement?.matches(":focus-visible")) {
  if (performance.now() - dernierBouge < 260 || pince) return;   /* second clic d'un double-clic, fin d'un pincement */
  if (viser(o)) aller(chemin.indexOf(o), clavier);
}
const remonter = (clavier) => aller(Math.round(cible) - 1, clavier);
/* l'objet à ouvrir sous le pointeur, au niveau où l'on se trouve */
function sousPointeur(x, y) {
  const o = chemin[stable], liste = (o?.enfants || []).map((e) => [e, Math.hypot(...(cam ? ecran(e) : [e.x, e.y]).map((v, i) => v - [x, y][i]))]).sort((a, b) => a[1] - b[1]);
  if (!liste.length) return null;
  if (!stable) { let plusPres = null, d = 1e9; for (const [a, p] of X.P) { const q = Math.hypot(p[0] - x, p[1] - y); if (q < d) { d = q; plusPres = a; } } if (d < 46 && !plusPres.k3s) return "ferme"; }
  return liste[0][0];
}
let averti = 0;
function pousser(du, x, y) {
  if (du > 0 && u < stable + .12 && cible <= stable + .12) {
    const o = sousPointeur(x, y);
    if (o === "ferme") { if (performance.now() - averti > 4000) { averti = performance.now(); annoncer("Maquette : seuls les nœuds du cluster s'ouvrent pour l'instant."); } return; }
    if (o) viser(o);
  }
  cible = Math.max(0, Math.min(chemin.length - 1 + (chemin.at(-1).enfants?.length ? 0 : .1), stable + 1, cible + du)); cible = Math.max(cible, stable - 1);
  clearTimeout(minuteur); X.animer();
}
function caler() { const d = cible - stable; aller(d > .1 ? stable + 1 : d < -.1 ? stable - 1 : stable); }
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
let pince = null;
const ecart = (t) => Math.hypot(t[0].clientX - t[1].clientX, t[0].clientY - t[1].clientY);
scene.addEventListener("touchstart", (e) => { if (e.touches.length !== 2) return; e.preventDefault(); clearTimeout(minuteur);
  const [a, b] = [ou(e.touches[0]), ou(e.touches[1])]; pince = { d: ecart(e.touches), c: cible, x: (a[0] + b[0]) / 2, y: (a[1] + b[1]) / 2 }; }, { passive: false });
scene.addEventListener("touchmove", (e) => { if (!pince || e.touches.length !== 2) return; e.preventDefault(); pousser(pince.c + Math.log2(ecart(e.touches) / pince.d) * .95 - cible, pince.x, pince.y); }, { passive: false });
const lacher = (e) => { if (pince && e.touches.length < 2) { caler(); setTimeout(() => { pince = null; }, 120); } };
scene.addEventListener("touchend", lacher); scene.addEventListener("touchcancel", lacher);
["gesturestart", "gesturechange"].forEach((n) => document.addEventListener(n, (e) => { if (scene.contains(e.target)) e.preventDefault(); }, { passive: false }));
fil.onclick = (e) => { const b = e.target.closest("button"); if (!b) return; const c = e.detail === 0; if (b.classList.contains("reculer")) remonter(c); else aller(+b.dataset.niveau, c); };
document.addEventListener("keydown", (e) => { if (e.key === "Escape" && cible > 0 && !scene.closest("[hidden]") && S("#fiche").hidden) { e.preventDefault(); remonter(true); } });

return { avancer, peindre, construire, ouvrir: (a) => { const o = racine?.enfants.find((n) => n.a === a); if (o) descendre(o); return !!o; }, etat: () => ({ u, cible, stable, chemin: chemin.map((c) => c.nom) }) };
})();
