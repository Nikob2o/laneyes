/* Laneyes — les pages, la fiche et les gestes. La carte d'accueil est dans carte.js.
   Sans bibliothèque ; les vues se choisissent par l'ancre (#/…). */
"use strict";

const etat = {
    vue: "carte",
    filtreEtat: "online",
    aIdentifier: false,
    tri: null,            // {cle, sens} : colonne choisie dans la liste des appareils
    noeud: "tous",        // filtre de la liste des pods
    recherche: "",
    journal: "tous",
    fiche: null,          // appareil ouvert dans le panneau
};

const $ = (sel, racine = document) => racine.querySelector(sel);
const $$ = (sel, racine = document) => [...racine.querySelectorAll(sel)];

// --- Outils ---------------------------------------------------------------

async function api(url, options = {}) {
    const resp = await fetch(url, {
        headers: { "Content-Type": "application/json" },
        ...options,
    });
    const corps = await resp.json().catch(() => ({}));
    if (resp.status === 401 && corps.connexion) {
        // V4 : une modification demande une session ; on y revient après la connexion.
        location.href = `/connexion?suite=${encodeURIComponent(location.hash || "#/")}`;
    }
    if (!resp.ok) {
        const err = new Error(corps.error || `HTTP ${resp.status}`);
        err.corps = corps;
        throw err;
    }
    return corps;
}

function esc(texte) {
    const d = document.createElement("div");
    d.textContent = texte == null ? "" : String(texte);
    return d.innerHTML;
}

// Les dates de l'API sont en UTC sans fuseau.
function dateUtc(iso) {
    if (!iso) return null;
    return new Date(/[zZ]|[+-]\d\d:\d\d$/.test(iso) ? iso : iso + "Z");
}

function ilYa(iso) {
    const d = dateUtc(iso);
    if (!d) return "—";
    const s = Math.max(0, (Date.now() - d.getTime()) / 1000);
    if (s < 60) return "à l'instant";
    if (s < 3600) return `${Math.round(s / 60)} min`;
    if (s < 86400) return `${Math.round(s / 3600)} h`;
    return `${Math.round(s / 86400)} j`;
}

function ilYaPhrase(iso) {
    const t = ilYa(iso);
    return t === "à l'instant" || t === "—" ? t : `il y a ${t}`;
}

function dateCourte(iso) {
    const d = dateUtc(iso);
    if (!d) return "—";
    return d.toLocaleDateString("fr-FR", { day: "2-digit", month: "2-digit" });
}

function dateHeure(iso) {
    const d = dateUtc(iso);
    if (!d) return "—";
    return `${d.toLocaleDateString("fr-FR", { day: "2-digit", month: "2-digit", year: "numeric" })} ${d.toLocaleTimeString("fr-FR", { hour: "2-digit", minute: "2-digit" })}`;
}

function duree(ms) {
    if (ms == null) return "—";
    if (ms < 60000) return `${(ms / 1000).toLocaleString("fr-FR", { maximumFractionDigits: 1 })} s`;
    const min = Math.floor(ms / 60000);
    const s = Math.round((ms % 60000) / 1000);
    return s ? `${min} min ${s} s` : `${min} min`;
}

// Bit « administré localement » : les téléphones récents tirent une MAC au hasard.
function macPrivee(mac) {
    return !!mac && /^.[26ae]/i.test(mac);
}

function fabricant(d) {
    if (d.vendor) return d.vendor;
    return macPrivee(d.mac_address) ? "MAC privée" : "Inconnu";
}

// Le nom donné à la main passe toujours devant le nom suggéré par Kubernetes.
function nomAffiche(d) {
    if (d.nom_affiche) return d.nom_affiche;  // V3 : calculé côté serveur, avec sa source
    if (d.custom_name) return d.custom_name;
    if (d.nom_suggere) return d.nom_suggere;
    if (d.hostname) return d.hostname;
    if (d.vendor) return `${d.vendor} · inconnu`;
    return "Appareil inconnu";
}

function systeme(os) {
    if (!os) return "Inconnu";
    const s = os.toLowerCase();
    if (/apple|mac os|ios|darwin/.test(s)) return "Apple";
    if (s.includes("windows")) return "Windows";
    if (s.includes("android")) return "Android";
    if (s.includes("qnap")) return "QNAP";
    if (/linux|ubuntu|debian|raspbian/.test(s)) return "Linux";
    if (/bsd/.test(s)) return "BSD";
    return "Autre";
}

// Système : nmap seulement quand sa détection est fiable (V2.1), sinon une déduction par le
// nom et le fabricant, sans pourcentage. La source est toujours dite dans la fiche.
function systemeCourt(d) {
    if (d.systeme_source === "nmap") return systeme(d.systeme);
    return d.systeme || "Inconnu";
}

function systemeLong(d) {
    if (d.systeme_source === "nmap") {
        return `${d.systeme} · nmap${d.systeme_confiance != null ? ` (${d.systeme_confiance} %)` : ""}`;
    }
    if (d.systeme_source === "deduit") return `${d.systeme} · déduit du nom et du fabricant`;
    return "Inconnu · lancer un scan approfondi";
}

// Ordre du nom (V3) : donné à la main, nœud k3s, mDNS, hostname DNS, fabricant.
const SOURCES_NOM = {
    k3s: ["k3s", "Nom suggéré par l'API Kubernetes"],
    mdns: ["mDNS", "Nom annoncé par l'appareil en mDNS"],
};

function sourceNom(d) {
    if (d.nom_source) return d.nom_source;
    if (d.custom_name) return "main";
    return d.nom_suggere ? "k3s" : "dns";
}

function estIdentifie(d) {
    return ["main", "k3s", "mdns"].includes(sourceNom(d));
}

// Nom + badge quand le nom est suggéré (k3s, mDNS) et pas donné à la main.
function celluleNom(d) {
    const s = SOURCES_NOM[sourceNom(d)];
    const badge = s ? `<span class="badge-k3s" title="${esc(s[1])}">${esc(s[0])}</span>` : "";
    return `<span class="nom-ligne"><span class="${estIdentifie(d) ? "" : "sans-nom"} tronque">${esc(nomAffiche(d))}</span>${badge}${puceStatut(d)}</span>`;
}

// V4 : statut voulu de l'appareil. « Accepté » est l'état normal : pas de puce.
const STATUTS = { attente: "En attente", accepte: "Accepté", bloque: "Bloqué" };

function puceStatut(d) {
    if (d.statut === "bloque") return `<span class="puce-statut puce-bloque">${d.statut_auto ? "Bloqué (auto)" : "Bloqué"}</span>`;
    if (d.statut === "attente" && d.reseau === "maison") return `<span class="puce-statut">En attente</span>`;
    return "";
}

function sousTitre(d) {
    if (!d.custom_name && d.nom_suggere) return d.nom_suggere_detail || "nœud k3s";
    if (sourceNom(d) === "mdns" && d.mdns_modele) return d.mdns_modele;
    if (d.custom_name && d.hostname) return d.hostname;
    return d.nom_suggere && d.custom_name ? `nœud k3s ${d.nom_suggere}` : "—";
}

function pastille(enLigne) {
    return `<span class="point ${enLigne ? "point-enligne" : "point-horsligne"}" aria-hidden="true"></span>`;
}

let minuteurAnnonce = null;
function annoncer(texte, erreur = false) {
    const el = $("#annonce");
    el.textContent = texte;
    el.classList.toggle("annonce-erreur", erreur);
    el.hidden = false;
    clearTimeout(minuteurAnnonce);
    minuteurAnnonce = setTimeout(() => { el.hidden = true; }, 5000);
}

// --- Navigation -----------------------------------------------------------

function lireAncre() {
    const ancre = location.hash.replace(/^#\/?/, "");
    if (ancre === "appareils") return { vue: "appareils", aIdentifier: false };
    if (ancre === "a-identifier") return { vue: "appareils", aIdentifier: true };
    if (ancre === "maison") return { vue: "appareils", aIdentifier: false };  // ancien lien
    if (ancre === "cluster") return { vue: "cluster" };
    if (ancre === "journal") return { vue: "journal" };
    if (ancre === "alertes") return { vue: "alertes" };
    const fiche = /^appareil\/(\d+)$/.exec(ancre);  // lien des notifications ntfy
    if (fiche) return { vue: "appareils", aIdentifier: false, fiche: fiche[1] };
    return { vue: "carte" };
}

function afficherVue() {
    const cible = lireAncre();
    etat.vue = cible.vue;
    $$(".vue").forEach((v) => { v.hidden = true; });
    $$(".nav a").forEach((a) => a.removeAttribute("aria-current"));
    const nav = cible.vue === "appareils" ? (cible.aIdentifier ? "a-identifier" : "appareils") : cible.vue === "cluster" ? "carte" : cible.vue;
    $(`[data-vue="${nav}"]`).setAttribute("aria-current", "page");
    const carte = cible.vue === "carte";
    document.body.classList.toggle("sur-carte", carte);
    $("#cadre").hidden = carte;
    $("#resume").hidden = !carte;
    if (!carte) Carte.cacher();

    if (cible.vue === "appareils") {
        etat.aIdentifier = cible.aIdentifier;
        // « Appareils » s'ouvre sur les appareils en ligne ; « À identifier » et une recherche, sur tous.
        etat.filtreEtat = cible.aIdentifier || etat.recherche ? "all" : "online";
        $("#filtre-a-identifier").checked = etat.aIdentifier;
        majTitreAppareils();
        $("#vue-appareils").hidden = false;
        if (cible.fiche) etat.filtreEtat = "all";
        majSegments();
        chargerAppareils();
        if (cible.fiche) ouvrirFiche(cible.fiche);
    } else if (cible.vue === "alertes") {
        $("#vue-alertes").hidden = false;
        chargerAlertes();
    } else if (cible.vue === "cluster") {
        $("#vue-cluster").hidden = false;
        chargerCluster();
    } else if (cible.vue === "journal") {
        $("#vue-journal").hidden = false;
        chargerJournal();
    } else {
        $("#vue-carte").hidden = false;
        Carte.montrer();
    }
    chargerComptes();
}

async function chargerComptes() {
    try {
        const c = await api("/api/devices/counts");
        $("#compte-appareils").textContent = c.total;
        $("#compte-a-identifier").textContent = c.a_identifier;
        $("#seg-online").textContent = c.online;
        $("#seg-offline").textContent = c.offline;
        $("#seg-all").textContent = c.total;
        return c;
    } catch (e) {
        return null;
    }
}

// --- Appareils ------------------------------------------------------------

function majSegments() {
    $$("[data-etat]").forEach((b) => b.setAttribute("aria-pressed", String(b.dataset.etat === etat.filtreEtat)));
}

// Tri par colonne ; sans choix, l'ordre du serveur (en ligne d'abord, puis vus récemment).
const CLES_TRI = {
    nom: (d) => nomAffiche(d).toLowerCase(),
    ip: (d) => (d.ip_address || "~").split(".").map((n) => n.padStart(3, "0")).join("."),
    mac: (d) => d.mac_address || "",
    fabricant: (d) => fabricant(d).toLowerCase(),
    systeme: (d) => systemeCourt(d).toLowerCase(),
    vu: (d) => -(dateUtc(d.last_seen) || 0),
};

function trierAppareils(liste) {
    $$("[data-tri]").forEach((b) => b.parentElement.setAttribute("aria-sort",
        etat.tri && etat.tri.cle === b.dataset.tri ? (etat.tri.sens > 0 ? "ascending" : "descending") : "none"));
    if (!etat.tri) return;
    const cle = CLES_TRI[etat.tri.cle];
    liste.sort((a, b) => {
        const x = cle(a), y = cle(b);
        return etat.tri.sens * (typeof x === "number" ? x - y : x.localeCompare(y, "fr"));
    });
}

let jetonAppareils = 0;
async function chargerAppareils() {
    const params = new URLSearchParams();
    if (etat.filtreEtat !== "all") params.set("status", etat.filtreEtat);
    if (etat.aIdentifier) params.set("a_identifier", "1");
    if (etat.recherche) params.set("q", etat.recherche);
    const jeton = ++jetonAppareils;
    let liste;
    try {
        liste = await api(`/api/devices?${params}`);
    } catch (e) {
        annoncer("Impossible de charger les appareils.", true);
        return;
    }
    trierAppareils(liste);
    if (jeton !== jetonAppareils) return;  // une frappe plus récente a déjà relancé la requête
    const corps = $("#corps-appareils");
    corps.innerHTML = liste.length ? liste.map((d) => `
        <tr class="ligne" data-fiche="${d.id}" tabindex="0">
            <td><span class="cellule-nom">${pastille(d.is_online)}<span class="nom-pile">
                ${celluleNom(d)}
                <span class="petit tronque">${esc(sousTitre(d))}</span></span></span></td>
            <td class="mono">${esc(d.ip_address || "—")}</td>
            <td class="mono discret">${esc(d.mac_address)}</td>
            <td class="secondaire tronque">${esc(fabricant(d))}</td>
            <td class="secondaire">${esc(systemeCourt(d))}</td>
            <td class="mono discret">${esc(ilYa(d.last_seen))}</td>
            <td class="cellule-action">${estIdentifie(d) ? "" : `<button class="btn btn-petit" type="button" data-nommer="${d.id}">Nommer</button>`}</td>
        </tr>`).join("") : `<tr><td colspan="7" class="vide">${etat.recherche ? "Aucun appareil ne correspond à cette recherche." : "Aucun appareil dans ce filtre."}</td></tr>`;

    const c = await chargerComptes();
    if (c) {
        const morceaux = [`${liste.length} appareil${liste.length > 1 ? "s" : ""} affiché${liste.length > 1 ? "s" : ""}`];
        if (liste.some((d) => !d.custom_name && d.nom_suggere)) morceaux.push("le badge k3s marque un nom suggéré par l'API Kubernetes ; il s'efface dès que vous donnez votre propre nom");
        if (c.fantomes) morceaux.push(`${c.fantomes} hors ligne depuis plus de 7 jours, archivables en une fois`);
        $("#note-appareils").innerHTML = esc(morceaux.join(" · ")) +
            (c.fantomes ? ` · <button class="lien" type="button" data-archiver-fantomes>Archiver les fantômes</button>` : "");
    }
}

function majTitreAppareils() {
    $("#titre-appareils").textContent = etat.aIdentifier ? "À identifier" : "Appareils";
}

// --- Cluster k3s ----------------------------------------------------------

let donneesCluster = null;

async function chargerCluster() {
    try {
        donneesCluster = await api("/api/cluster");
    } catch (e) {
        donneesCluster = { disponible: false, raison: "Laneyes n'a pas pu interroger l'API Kubernetes." };
    }
    const c = donneesCluster;
    $("#cluster-indisponible").hidden = c.disponible;
    $("#cluster-contenu").hidden = !c.disponible;
    if (!c.disponible) {
        $("#sous-titre-cluster").textContent = `${c.cidrs[0] || ""} · indisponible`;
        $("#cluster-raison").textContent = c.raison || "";
        return;
    }
    const nbPods = c.pods.length;
    $("#sous-titre-cluster").textContent =
        `${c.cidrs[0]} · ${c.noeuds.length} nœud${c.noeuds.length > 1 ? "s" : ""} · ${nbPods} pod${nbPods > 1 ? "s" : ""} · vue en direct, sans historique`;
    // Les tunnels : un par nœud, vers son sous-réseau de pods. Celui du nœud local n'est pas un tunnel.
    const local = c.noeud_local;
    // Les 5 nœuds : le local montre son sous-réseau de pods (pas de tunnel vers lui-même),
    // les autres le tunnel Flannel par lequel Laneyes les voit.
    $("#tunnels-depuis").textContent = local ? `· vus depuis ${local}, par tunnel Flannel` : "· tunnels Flannel";
    const pods = (n) => `${n.pods} pod${n.pods > 1 ? "s" : ""}`;
    const tri = [...c.noeuds].sort((a, b) => (b.ici - a.ici) || a.nom.localeCompare(b.nom));
    $("#tunnels").innerHTML = tri.map((n) => n.ici ? `
        <div class="carte tunnel tunnel-local">
            <span>${esc(n.nom)} <span class="discret">· ce nœud</span></span>
            <span class="mono petit">${esc(n.pod_cidr || "—")} · ${pods(n)}</span>
        </div>` : `
        <div class="carte tunnel">
            <span>vers ${esc(n.nom)}</span>
            <span class="mono petit">tunnel ${esc(n.tunnel || "—")} · ${pods(n)}</span>
        </div>`).join("") || `<p class="vide-court">Aucun nœud.</p>`;
    if (etat.noeud !== "tous" && !c.noeuds.some((n) => n.nom === etat.noeud)) etat.noeud = "tous";
    $("#filtre-noeuds").innerHTML = [["tous", "Tous"], ...c.noeuds.map((n) => [n.nom, n.nom])].map(([v, l]) =>
        `<button type="button" data-noeud="${esc(v)}" aria-pressed="${v === etat.noeud}">${esc(l)}</button>`).join("");
    afficherPods();
}

function afficherPods() {
    const pods = donneesCluster.pods.filter((p) => etat.noeud === "tous" || p.noeud === etat.noeud);
    $$("[data-noeud]").forEach((b) => b.setAttribute("aria-pressed", String(b.dataset.noeud === etat.noeud)));
    $("#corps-pods").innerHTML = pods.length ? pods.map((p) => `
        <tr>
            <td><span class="cellule-nom">${pastille(true)}<span class="tronque">${esc(p.app)} <span class="mono petit">${esc(p.suffixe)}</span></span></span></td>
            <td class="secondaire">${esc(p.namespace)}</td>
            <td class="mono secondaire">${esc(p.ip)}</td>
            <td class="secondaire">${esc(p.noeud || "—")}</td>
        </tr>`).join("") : `<tr><td colspan="4" class="vide">Aucun pod sur ce nœud.</td></tr>`;
}

// --- Fiche : historique des ports, surveillance (V3) -----------------------

const CHANGEMENTS = { initial: "relevé initial", ouvert: "ouvert", ferme: "fermé" };

async function chargerHistoriquePorts(id) {
    const el = $("#fiche-historique-ports");
    let evts = [];
    try { evts = await api(`/api/devices/${id}/ports`); } catch (e) { evts = []; }
    el.innerHTML = evts.length ? `<ul class="historique">${evts.map((e) => `
        <li class="historique-${esc(e.changement)}">
            <span class="mono">${esc(dateHeure(e.vu_le))}</span>
            <span class="mono">${esc(e.port)}/${esc(e.protocol)}</span>
            <span class="secondaire">${esc(e.service || "—")}</span>
            <span class="changement">${esc(CHANGEMENTS[e.changement] || e.changement)}</span>
        </li>`).join("")}</ul>` : `<p class="vide-court">Aucun changement relevé.</p>`;
}

async function basculerSurveillance(ev) {
    const d = etat.fiche;
    if (!d) return;
    try {
        await api(`/api/devices/${d.id}`, { method: "PUT", body: JSON.stringify({ surveille: ev.target.checked }) });
        d.surveille = ev.target.checked;
        annoncer(ev.target.checked ? `« ${nomAffiche(d)} » est surveillé : alerte s'il ne répond plus.` : "Surveillance retirée.");
    } catch (e) {
        ev.target.checked = !ev.target.checked;
        annoncer("Modification impossible.", true);
    }
}

// --- Accès à Internet (V4) --------------------------------------------------

const RESULTATS = { ok: "appliqué", sans_ha: "voulu, Home Assistant non configuré",
                    entite_absente: "voulu, pas encore d'interrupteur Livebox", echec: "échec",
                    rien_a_faire: "déjà en place" };
const ORIGINES = { fiche: "depuis la fiche", ntfy: "depuis la notification", auto: "automatique",
                   strict: "auto (mode strict)", migration: "migration" };

async function chargerAcces(d) {
    const bloc = $("#fiche-acces");
    bloc.hidden = d.reseau !== "maison";
    if (bloc.hidden) return;
    $$("[data-statut]").forEach((b) => b.setAttribute("aria-pressed", String(b.dataset.statut === d.statut)));
    $("#fiche-acces-auto").hidden = !(d.statut === "bloque" && d.statut_auto);
    // Box et nœuds : le serveur refuse le blocage, le bouton n'est pas proposé.
    $('[data-statut="bloque"]').hidden = Boolean(d.blocage_refuse) && d.statut !== "bloque";
    const reel = $("#fiche-acces-reel");
    reel.textContent = "Lecture de Home Assistant…";
    let a;
    try { a = await api(`/api/devices/${d.id}/acces`); } catch (e) { reel.textContent = "État indisponible."; return; }
    const r = a.reel;
    let texte;
    if (!a.ha_configure) texte = "Home Assistant n'est pas configuré : le statut est enregistré, rien n'est coupé.";
    else if (r.raison) texte = r.raison + (d.statut === "bloque" ? " : le blocage s'appliquera dès qu'il apparaîtra." : ".");
    else texte = r.etat === "off" ? "Livebox : accès Internet coupé." : r.etat === "on" ? "Livebox : accès Internet ouvert." : `Livebox : ${r.etat}.`;
    reel.innerHTML = `<span class="point ${r.ecart ? "point-echec" : r.etat === "off" ? "point-horsligne" : "point-enligne"}" aria-hidden="true"></span>${esc(texte)}` +
        (r.ecart ? `<span class="ecart">Écart : voulu « ${esc(STATUTS[a.statut])} », Home Assistant dit l'inverse.</span>` : "");
    $("#fiche-gestes").innerHTML = a.gestes.length ? `<ul class="historique">${a.gestes.map((g) => `
        <li>
            <span class="mono">${esc(dateHeure(g.quand))}</span>
            <span>${esc(STATUTS[g.statut] || g.statut)}</span>
            <span class="secondaire">${esc(ORIGINES[g.origine] || g.origine)}${g.client ? ` · <span class="mono">${esc(g.client)}</span>` : ""}</span>
            <span class="changement ${g.resultat === "echec" ? "historique-ouvert" : ""}">${esc(RESULTATS[g.resultat] || g.resultat)}</span>
        </li>`).join("")}</ul>` : `<p class="vide-court">Aucun geste pour cet appareil.</p>`;
}

async function changerStatut(statut) {
    const d = etat.fiche;
    if (!d || d.statut === statut) return;
    if (statut === "bloque" && !confirm(`Couper l'accès Internet de « ${nomAffiche(d)} » ? Il garde l'accès au réseau de la maison.`)) return;
    try {
        const r = await api(`/api/devices/${d.id}/statut`, { method: "POST", body: JSON.stringify({ statut }) });
        etat.fiche = r.appareil;
        annoncer(`${STATUTS[statut]} : ${RESULTATS[r.geste.resultat] || r.geste.resultat}.`, r.geste.resultat === "echec");
        chargerAcces(r.appareil);
        rafraichir();
    } catch (e) {
        if (!(e.corps && e.corps.connexion)) annoncer(e.message || "Modification impossible.", true);
    }
}

async function chargerSession() {
    try {
        const s = await api("/api/session");
        $("#session-etat").innerHTML = !s.mot_de_passe_configure
            ? `<span class="petit">Modifications désactivées (pas de mot de passe)</span>`
            : s.connecte
                ? `<form method="post" action="/deconnexion"><span class="petit">Connecté</span> <button class="lien petit" type="submit">Se déconnecter</button></form>`
                : `<a class="lien petit" href="/connexion?suite=${encodeURIComponent(location.hash || "#/")}">Se connecter pour modifier</a>`;
    } catch (e) { /* lecture seule : rien à afficher */ }
}

// --- Alertes (V3) -----------------------------------------------------------

const GENRES = { nouveau: "Nouvel appareil", resume: "Nouveaux appareils", absent: "Absent", retour: "De retour",
                 ports: "Ports", test: "Test", strict: "Mode strict", usurpation: "Usurpation" };
const ETATS = { envoyee: "envoyée", silence: "retenue (silence)", echec: "échec d'envoi", non_configure: "ntfy non configuré" };

async function chargerAlertes() {
    let a;
    try { a = await api("/api/alertes"); } catch (e) { annoncer("Impossible de charger les alertes.", true); return; }
    $("#ntfy-etat").innerHTML = a.ntfy_configure
        ? `<span class="point point-enligne" aria-hidden="true"></span>Envoi vers <span class="mono">${esc(a.ntfy_cible)}</span>`
        : `<span class="point point-horsligne" aria-hidden="true"></span>${esc(a.ntfy_raison)}`;
    $("#alertes-silence").checked = a.silence;
    $("#alertes-strict").checked = a.mode_strict;
    $("#alertes-strict-exclusions").textContent =
        "Un appareil se reconnaît à sa MAC, jamais à son IP : une MAC inconnue est bloquée même sur une IP fixe. " +
        `Exceptions : les appareils déjà connus, ${a.baux_fixes} bail(s) fixe(s) de Pi-hole, et le cluster. ` +
        `Au-delà de ${a.strict_suspendu_au_dela} nouveaux appareils dans un même scan, le mode strict se suspend pour ce scan.`;
    $("#alertes-test").disabled = !a.ntfy_configure;
    $("#alertes-regles").textContent =
        `Un nouvel appareil du réseau Maison : une alerte par appareil et par 24 h, résumée au-delà de ${a.resume_au_dela} en un scan. ` +
        `Un appareil surveillé : alerte après ${a.seuil_absences} scans rapides sans réponse, puis à son retour. ` +
        `Un nouveau port ouvert : une alerte par appareil et par scan approfondi. Le cluster n'alerte jamais.`;
    $("#liste-surveilles").innerHTML = a.surveilles.length ? a.surveilles.map((d) => `
        <li class="ligne-liste">
            ${pastille(d.is_online)}
            <button class="ligne-liste-texte" type="button" data-fiche="${d.id}">
                ${celluleNom(d)}
                <span class="mono petit">${esc(d.ip_address || "—")} · ${d.is_online ? "en ligne" : `absent depuis ${esc(ilYa(d.last_seen))}`}</span>
            </button>
        </li>`).join("") : `<li class="vide">Aucun appareil surveillé. Cochez « À surveiller » dans une fiche.</li>`;
    $("#liste-suggestions").innerHTML = a.suggestions.length ? a.suggestions.map((s) => `
        <li class="ligne-liste">
            <span class="ligne-liste-texte"><span class="tronque">${esc(s.nom)}</span><span class="mono petit">${esc(s.ip || "—")}</span></span>
            <button class="btn btn-petit" type="button" data-surveiller="${s.id}">Surveiller</button>
        </li>`).join("") : `<li class="vide">Rien à suggérer.</li>`;
    $("#liste-notifications").innerHTML = a.notifications.length ? a.notifications.map((n) => `
        <li class="notification">
            <div class="notification-tete">
                <span class="etiquette-genre genre-${esc(n.genre)}">${esc(GENRES[n.genre] || n.genre)}</span>
                <span class="mono petit">${esc(dateHeure(n.envoyee_le))}</span>
            </div>
            <span class="notification-titre">${esc(n.titre)}</span>
            <span class="secondaire petit notification-message">${esc(n.message || "")}</span>
            <span class="petit ${n.etat === "envoyee" ? "discret" : "etat-retenu"}">${esc(ETATS[n.etat] || n.etat)}</span>
        </li>`).join("") : `<li class="vide">Aucune alerte pour l'instant.</li>`;
}

// --- Fiche ----------------------------------------------------------------

async function ouvrirFiche(id, { nommer = false } = {}) {
    let d, presence;
    try {
        [d, presence] = await Promise.all([api(`/api/devices/${id}`), api(`/api/devices/${id}/presence?days=14`)]);
    } catch (e) {
        annoncer("Impossible d'ouvrir la fiche.", true);
        return;
    }
    await Carte.pret();
    etat.fiche = d;
    $("#fiche-liaison").innerHTML = Carte.liaisonHtml(d.id);
    $("#fiche-jour").innerHTML = Carte.jourHtml(d.id);
    $("#fiche-jour").hidden = !$("#fiche-jour").innerHTML;
    $("#fiche-etat").innerHTML = `${pastille(d.is_online)}${esc(d.is_online ? `En ligne, vu ${ilYaPhrase(d.last_seen)}` : `Hors ligne, vu ${ilYaPhrase(d.last_seen)}`)}`;
    const nom = $("#fiche-nom");
    nom.value = d.custom_name || "";
    nom.placeholder = d.nom_suggere ? `${d.nom_suggere} (suggéré par k3s)` : "Donner un nom à cet appareil";
    $("#fiche-notes").value = d.notes || "";

    const champs = [
        ["Adresse IP", d.ip_address || "—", true],
        ["MAC", d.mac_address, true],
        ...(d.nom_suggere ? [["Nom suggéré", `${d.nom_suggere} · ${d.nom_suggere_detail}`, false]] : []),
        ["Nom d'hôte", d.hostname || "—", false],
        ["Fabricant", fabricant(d), false],
        ["Système", systemeLong(d), false],
        ["Vu la 1re fois", dateHeure(d.first_seen), true],
        ["Vu la dernière", ilYaPhrase(d.last_seen), true],
    ];
    $("#fiche-champs").innerHTML = champs.map(([k, v, mono]) =>
        `<dt>${esc(k)}</dt><dd class="${mono ? "mono" : ""}">${esc(v)}</dd>`).join("");

    const jours = presence.filter((j) => j.present).length;
    const frise = $("#fiche-frise");
    frise.setAttribute("aria-label", `Vu ${jours} jour${jours > 1 ? "s" : ""} sur les 14 derniers`);
    frise.innerHTML = presence.map((j) =>
        `<span class="frise-jour${j.present ? " present" : ""}" title="${esc(dateCourte(j.date))}${j.present ? " : vu" : " : absent"}"></span>`).join("");
    $("#fiche-frise-axe").innerHTML = `<span>${esc(dateCourte(presence[0].date))}</span><span>${esc(dateCourte(presence[presence.length - 1].date))}</span>`;

    let ports = [];
    try { ports = d.open_ports ? JSON.parse(d.open_ports) : []; } catch (e) { ports = []; }
    $("#fiche-ports").innerHTML = ports.length
        ? `<ul class="ports">${ports.map((p) => `<li><span class="mono">${esc(p.port)}/${esc(p.protocol || "tcp")}</span><span class="secondaire">${esc([p.service, p.product, p.version].filter(Boolean).join(" ") || "—")}</span></li>`).join("")}</ul>`
        : `<p class="vide-court">Pas encore de scan approfondi pour cet appareil.</p>`;
    afficherDhcp(d.dhcp);
    $("#fiche-archiver").textContent = d.archived ? "Désarchiver" : "Archiver";
    const surveille = $("#fiche-surveille");
    surveille.checked = !!d.surveille;
    $("#fiche-surveille-etat").textContent = d.surveille && d.absences
        ? `absent des ${d.absences} derniers scans rapides` : "";
    chargerHistoriquePorts(d.id);
    chargerAcces(d);

    $("#voile").hidden = false;
    const f = $("#fiche"), origine = Carte.choisir(d.id), dejaOuverte = !f.hidden;
    f.dataset.etat = d.statut === "bloque" ? "bloque" : !d.is_online ? "absent" : estIdentifie(d) ? "present" : "inconnu";
    f.hidden = false;
    if (!dejaOuverte) {
        f.scrollTop = 0;
        // La fenêtre naît de l'appareil touché sur la carte.
        f.style.transformOrigin = origine ? `${origine[0] - f.offsetLeft}px ${origine[1] - f.offsetTop}px` : "100% 50%";
    }
    document.body.classList.add("fiche-ouverte");
    if (nommer) { nom.focus(); nom.select(); } else { $("#fiche-fermer").focus(); }
}

// V5.1 : empreinte DHCP (lecture seule). Les écarts comptés sont ceux des options 55 et 60, ceux
// qui ont déclenché « usurpation possible » ; un simple renommage n'en est pas un.
function afficherDhcp(e) {
    if (!e) {
        $("#fiche-dhcp").innerHTML = `<p class="vide-court">Jamais vu en DHCP : adresse fixée à la main, ou aucune demande depuis la mise en service de l'écoute.</p>`;
        return;
    }
    const champs = [
        ["Paramètres", e.parametres || "—", true],
        ["Classe", e.classe || "—", true],
        ["Nom annoncé", e.nom || "—", false],
        ["Vue la 1re fois", dateHeure(e.premiere_vue), true],
        ["Vue la dernière", ilYaPhrase(e.derniere_vue), true],
        ["Demandes", `${e.vues} · ${e.ecarts} écart${e.ecarts > 1 ? "s" : ""}`, true],
    ];
    $("#fiche-dhcp").innerHTML = `<dl class="fiche-champs">${champs.map(([k, v, mono]) =>
        `<dt>${esc(k)}</dt><dd class="${mono ? "mono" : ""}">${esc(v)}</dd>`).join("")}</dl>`;
}

function fermerFiche() {
    $("#voile").hidden = true;
    $("#fiche").hidden = true;
    document.body.classList.remove("fiche-ouverte");
    etat.fiche = null;
    Carte.choisir(null);
}

async function enregistrerFiche() {
    const d = etat.fiche;
    if (!d) return;
    try {
        await api(`/api/devices/${d.id}`, {
            method: "PUT",
            body: JSON.stringify({ custom_name: $("#fiche-nom").value, notes: $("#fiche-notes").value }),
        });
    } catch (e) {
        annoncer("Enregistrement impossible.", true);
        return;
    }
    annoncer("Fiche enregistrée.");
    fermerFiche();
    rafraichir();
}

async function archiverFiche() {
    const d = etat.fiche;
    if (!d) return;
    try {
        await api(`/api/devices/${d.id}/${d.archived ? "unarchive" : "archive"}`, { method: "POST" });
    } catch (e) {
        annoncer("Archivage impossible.", true);
        return;
    }
    annoncer(d.archived ? "Appareil désarchivé." : `« ${nomAffiche(d)} » archivé : il ne s'affiche plus dans les listes.`);
    fermerFiche();
    rafraichir();
}

// --- Fantômes -------------------------------------------------------------

async function archiverFantomes() {
    let n;
    try {
        n = (await api("/api/devices/counts")).fantomes;
    } catch (e) { return; }
    if (!n) { annoncer("Aucun fantôme à archiver."); return; }
    const dialogue = $("#dialogue-fantomes");
    $("#dialogue-texte").textContent = `${n} appareil${n > 1 ? "s" : ""} hors ligne depuis plus de 7 jours ${n > 1 ? "seront masqués" : "sera masqué"} des listes. Rien n'est supprimé, et un appareil qui revient sur le réseau réapparaît de lui-même.`;
    dialogue.returnValue = "";
    dialogue.showModal();
    dialogue.addEventListener("close", async () => {
        if (dialogue.returnValue !== "oui") return;
        try {
            const r = await api("/api/devices/archive-ghosts", { method: "POST", body: JSON.stringify({ confirm: true }) });
            annoncer(`${r.archived} appareil${r.archived > 1 ? "s" : ""} archivé${r.archived > 1 ? "s" : ""}.`);
        } catch (e) {
            annoncer("Archivage impossible.", true);
        }
        rafraichir();
    }, { once: true });
}

// --- Scans ----------------------------------------------------------------

async function lancerScan(type, cible = null) {
    const boutons = $$("[data-scan], #fiche-scan");
    boutons.forEach((b) => { b.disabled = true; });
    if (type === "quick") Carte.scanDemande(true);
    annoncer(type === "quick" ? "Scan rapide en cours…" : "Scan approfondi en cours, cela peut prendre quelques minutes…");
    try {
        const r = await api(`/api/scan/${type}`, { method: "POST", body: JSON.stringify(cible ? { target_ip: cible } : {}) });
        if (type === "quick") {
            annoncer(`Scan terminé : ${r.hosts_found} hôte${r.hosts_found > 1 ? "s" : ""}, ${r.new_devices} nouveau${r.new_devices > 1 ? "x" : ""}.`);
        } else {
            annoncer(`Scan approfondi terminé : ${r.devices_scanned} appareil${r.devices_scanned > 1 ? "s" : ""} analysé${r.devices_scanned > 1 ? "s" : ""}.`);
        }
    } catch (e) {
        annoncer("Le scan a échoué ; le détail est dans le journal.", true);
    } finally {
        if (type === "quick") Carte.scanDemande(false);
        boutons.forEach((b) => { b.disabled = false; });
    }
    if (cible && etat.fiche) ouvrirFiche(etat.fiche.id);
    rafraichir();
}

// --- Journal --------------------------------------------------------------

const TYPES = { quick: "Rapide", deep: "Approfondi" };

async function chargerJournal() {
    const params = new URLSearchParams({ limit: "200" });
    if (etat.journal === "quick" || etat.journal === "deep") params.set("type", etat.journal);
    if (etat.journal === "failed") params.set("status", "failed");
    let evenements;
    try {
        evenements = await api(`/api/events?${params}`);
    } catch (e) {
        annoncer("Impossible de charger le journal.", true);
        return;
    }
    $$("[data-journal]").forEach((b) => b.setAttribute("aria-pressed", String(b.dataset.journal === etat.journal)));
    $("#corps-journal").innerHTML = evenements.length ? evenements.map((e) => {
        const echec = e.status === "failed";
        const d = dateUtc(e.started_at);
        const heure = d ? `${d.toLocaleDateString("fr-FR", { day: "2-digit", month: "2-digit" })} ${d.toLocaleTimeString("fr-FR", { hour: "2-digit", minute: "2-digit" })}` : "—";
        return `<tr class="ligne-journal"${echec && e.message ? ` title="${esc(e.message.split("\n")[0])}"` : ""}>
            <td><span class="cellule-nom"><span class="point ${echec ? "point-echec" : "point-enligne"}" aria-hidden="true"></span><span class="mono">${esc(heure)}</span>${echec ? `<span class="sr">échec</span>` : ""}</span></td>
            <td class="secondaire">${esc(TYPES[e.scan_type] || e.scan_type)}</td>
            <td class="mono discret">${esc(e.target || "—")}</td>
            <td class="nombre mono">${echec ? "—" : esc(e.hosts_found)}</td>
            <td class="nombre mono ${e.new_devices ? "" : "discret"}">${echec ? "—" : esc(e.new_devices)}</td>
            <td class="nombre mono secondaire">${esc(duree(e.duration_ms))}</td>
        </tr>`;
    }).join("") : `<tr><td colspan="6" class="vide">Aucun scan dans ce filtre.</td></tr>`;
}

// --- Câblage --------------------------------------------------------------

function rafraichir() {
    if (etat.vue === "appareils") chargerAppareils();
    else if (etat.vue === "cluster") chargerCluster();
    else if (etat.vue === "alertes") chargerAlertes();
    else if (etat.vue === "journal") chargerJournal();
    else Carte.charger();
    chargerComptes();
}

document.addEventListener("click", (ev) => {
    const nommer = ev.target.closest("[data-nommer]");
    if (nommer) { ouvrirFiche(nommer.dataset.nommer, { nommer: true }); return; }
    const fiche = ev.target.closest("[data-fiche]");
    if (fiche) { ouvrirFiche(fiche.dataset.fiche); return; }
    const scan = ev.target.closest("[data-scan]");
    if (scan) { lancerScan(scan.dataset.scan); return; }
    if (ev.target.closest("[data-archiver-fantomes]")) { archiverFantomes(); return; }
    const seg = ev.target.closest("[data-etat]");
    if (seg) { etat.filtreEtat = seg.dataset.etat; majSegments(); chargerAppareils(); return; }
    const tri = ev.target.closest("[data-tri]");
    if (tri) {
        const cle = tri.dataset.tri;
        etat.tri = etat.tri && etat.tri.cle === cle ? (etat.tri.sens > 0 ? { cle, sens: -1 } : null) : { cle, sens: 1 };
        chargerAppareils();
        return;
    }
    const noeud = ev.target.closest("[data-noeud]");
    if (noeud) { etat.noeud = noeud.dataset.noeud; afficherPods(); return; }
    const surv = ev.target.closest("[data-surveiller]");
    if (surv) {
        api(`/api/devices/${surv.dataset.surveiller}`, { method: "PUT", body: JSON.stringify({ surveille: true }) })
            .then(() => { annoncer("Appareil surveillé."); chargerAlertes(); })
            .catch(() => annoncer("Modification impossible.", true));
        return;
    }
    const j = ev.target.closest("[data-journal]");
    if (j) { etat.journal = j.dataset.journal; chargerJournal(); }
});

document.addEventListener("keydown", (ev) => {
    if (ev.key === "Escape" && etat.fiche) { fermerFiche(); return; }
    if (ev.key === "Enter" && ev.target.matches("tr[data-fiche]")) ouvrirFiche(ev.target.dataset.fiche);
});

let minuteurRecherche = null;
$("#recherche-appareils").addEventListener("input", (ev) => {
    etat.recherche = ev.target.value.trim();
    clearTimeout(minuteurRecherche);
    minuteurRecherche = setTimeout(chargerAppareils, 200);
});
$("#filtre-a-identifier").addEventListener("change", (ev) => {
    etat.aIdentifier = ev.target.checked;
    majTitreAppareils();
    chargerAppareils();
});
$("#fiche-fermer").addEventListener("click", fermerFiche);
$("#voile").addEventListener("click", fermerFiche);
$("#fiche-enregistrer").addEventListener("click", enregistrerFiche);
$("#fiche-nom").addEventListener("keydown", (ev) => { if (ev.key === "Enter") enregistrerFiche(); });
$("#fiche-archiver").addEventListener("click", archiverFiche);
$("#fiche-surveille").addEventListener("change", basculerSurveillance);
$$("[data-statut]").forEach((b) => b.addEventListener("click", () => changerStatut(b.dataset.statut)));
chargerSession();
$("#alertes-silence").addEventListener("change", async (ev) => {
    try {
        await api("/api/alertes/silence", { method: "POST", body: JSON.stringify({ actif: ev.target.checked }) });
        annoncer(ev.target.checked ? "Silence : les alertes sont consignées mais pas envoyées." : "Alertes réactivées.");
    } catch (e) { ev.target.checked = !ev.target.checked; annoncer("Modification impossible.", true); }
});
$("#alertes-strict").addEventListener("change", async (ev) => {
    const actif = ev.target.checked;
    if (actif && !confirm("Activer le mode strict ? Chaque NOUVEL appareil de la maison perdra son accès Internet jusqu'à ce que vous l'acceptiez.")) {
        ev.target.checked = false;
        return;
    }
    try {
        await api("/api/alertes/mode-strict", { method: "POST", body: JSON.stringify({ actif }) });
        annoncer(actif ? "Mode strict activé : les nouveaux appareils seront bloqués d'office." : "Mode strict désactivé.");
    } catch (e) { ev.target.checked = !actif; if (!(e.corps && e.corps.connexion)) annoncer("Modification impossible.", true); }
});
$("#alertes-test").addEventListener("click", async () => {
    try { await api("/api/alertes/test", { method: "POST" }); annoncer("Notification de test envoyée."); }
    catch (e) { annoncer("Envoi impossible : ntfy ne répond pas.", true); }
    chargerAlertes();
});
$("#fiche-scan").addEventListener("click", () => { if (etat.fiche) lancerScan("deep", etat.fiche.ip_address); });

window.addEventListener("hashchange", afficherVue);  // premier affichage : fin de index.html, après carte.js
