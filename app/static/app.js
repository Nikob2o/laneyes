/* Laneyes — les pages, la fiche et les gestes. La carte d'accueil est dans carte.js.
   Sans bibliothèque ; les vues se choisissent par l'ancre (#/…). */
"use strict";

const etat = {
    vue: "carte",
    filtreEtat: "online",
    tri: null,            // {cle, sens} : colonne choisie dans la liste des appareils
    noeud: "tous",        // filtre de la liste des pods
    recherche: "",
    journal: "tous",      // filtre de la liste des scans
    recit: "tout",        // filtre du récit, en haut du Journal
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
        // La modification refusée n'est jamais rejouée en silence : au retour, on rouvre la fiche et on le dit.
        const retour = etat.fiche ? `#/appareil/${etat.fiche.id}` : location.hash || "#/";
        sessionStorage.setItem("modification-perdue", String(Date.now()));
        location.href = `/connexion?suite=${encodeURIComponent(retour)}`;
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
    k3s: ["k3s", "Nœud du cluster k3s"],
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
    // Un nœud garde son badge k3s même quand il porte un nom donné à la main.
    const s = SOURCES_NOM[d.nom_suggere ? "k3s" : sourceNom(d)];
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
    if (d.custom_name && d.nom_suggere) return d.custom_name === d.nom_suggere ? d.nom_suggere_detail || "nœud k3s" : `${d.nom_suggere} · nœud k3s`;
    return (d.custom_name && d.hostname) || "—";
}

function pastille(enLigne) {
    return `<span class="point ${enLigne ? "point-enligne" : "point-horsligne"}" aria-hidden="true"></span>`;
}

let minuteurAnnonce = null;
function annoncer(texte, erreur = false, duree = 5000) {
    const el = $("#annonce");
    el.textContent = texte;
    el.classList.toggle("annonce-erreur", erreur);
    el.hidden = false;
    clearTimeout(minuteurAnnonce);
    minuteurAnnonce = setTimeout(() => { el.hidden = true; }, duree);
}

// Retour de la page de connexion après une modification refusée.
async function direModificationPerdue() {
    const quand = Number(sessionStorage.getItem("modification-perdue"));
    sessionStorage.removeItem("modification-perdue");
    if (!quand || Date.now() - quand > 15 * 60000) return;
    const s = await api("/api/session").catch(() => null);
    annoncer(s && s.connecte ? "Vous êtes connecté, mais la modification n'a pas été enregistrée : refaites-la."
        : "Modification non enregistrée : il faut se connecter d'abord.", true, 15000);
}

// --- Navigation -----------------------------------------------------------

function lireAncre() {
    const ancre = location.hash.replace(/^#\/?/, "");
    if (ancre === "appareils") return { vue: "appareils" };
    if (ancre === "a-identifier") return { vue: "a-identifier" };
    if (ancre === "maison") return { vue: "appareils" };  // ancien lien
    if (ancre === "cluster") return { vue: "cluster" };
    if (ancre === "journal") return { vue: "journal" };
    if (ancre === "alertes") return { vue: "alertes" };
    const fiche = /^appareil\/(\d+)$/.exec(ancre);  // lien des notifications ntfy
    if (fiche) return { vue: "appareils", fiche: fiche[1] };
    return { vue: "carte" };
}

function afficherVue() {
    const cible = lireAncre();
    etat.vue = cible.vue;
    $$(".vue").forEach((v) => { v.hidden = true; });
    $$(".nav a").forEach((a) => a.removeAttribute("aria-current"));
    const nav = cible.vue === "cluster" ? "carte" : cible.vue;
    $(`[data-vue="${nav}"]`).setAttribute("aria-current", "page");
    const carte = cible.vue === "carte";
    document.body.classList.toggle("sur-carte", carte);
    $("#cadre").hidden = carte;
    $("#resume").hidden = !carte;
    if (!carte) Carte.cacher();

    if (cible.vue === "appareils") {
        // S'ouvre sur les appareils en ligne ; une recherche porte sur tous.
        etat.filtreEtat = etat.recherche ? "all" : "online";
        $("#vue-appareils").hidden = false;
        if (cible.fiche) etat.filtreEtat = "all";
        majSegments();
        chargerAppareils();
        if (cible.fiche) ouvrirFiche(cible.fiche);
    } else if (cible.vue === "a-identifier") {
        $("#vue-a-identifier").hidden = false;
        chargerAIdentifier();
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
    $("#tri-mobile").value = etat.tri ? `${etat.tri.cle}:${etat.tri.sens}` : "";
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
        if (c.fantomes) morceaux.push(`${c.fantomes} hors ligne depuis plus de 7 jours, archivables en une fois`);
        $("#note-appareils").innerHTML = esc(morceaux.join(" · ")) +
            (c.fantomes ? ` · <button class="lien" type="button" data-archiver-fantomes>Archiver les fantômes</button>` : "");
    }
}

// --- À identifier -----------------------------------------------------------

// De quoi reconnaître l'appareil, et les gestes sur place : la fiche reste à un clic pour le reste.
async function chargerAIdentifier() {
    const zone = $("#liste-a-identifier");
    let liste;
    try {
        liste = await api("/api/devices?a_identifier=1");
        await Carte.charger();
        await Carte.pret();
        liste = await Promise.all(liste.map((d) => api(`/api/devices/${d.id}`).catch(() => d)));
    } catch (e) {
        annoncer("Impossible de charger les appareils à identifier.", true);
        return;
    }
    if (zone.contains(document.activeElement) && document.activeElement.value) return;  // ne pas effacer une saisie
    zone.innerHTML = liste.map((d) => {
        const indices = [
            ["Fabricant", d.vendor || (macPrivee(d.mac_address) ? "MAC privée : sans doute un téléphone, une tablette ou une montre" : "Inconnu")],
            ["Système", d.systeme ? systemeLong(d) : null],
            ["Nom annoncé", (d.dhcp && d.dhcp.nom) || d.hostname],
            ["Signature DHCP", d.dhcp && d.dhcp.classe],
            ["Première vue", `${dateHeure(d.first_seen)} (${ilYaPhrase(d.first_seen)})`],
            ["Dernière vue", ilYaPhrase(d.last_seen)],
            ["Adresses", `${d.ip_address || "—"} · ${d.mac_address}`],
        ].filter((x) => x[1]);
        return `<article class="carte inconnu-carte" data-inconnu="${d.id}" data-ton="${d.statut === "bloque" ? "bloque" : "inconnu"}">
            <header><span class="medaille">${Carte.genreHtml(d.id)}</span>
                <div><h2>${esc(nomAffiche(d))}</h2><span class="etat-ligne">${pastille(d.is_online)}${d.is_online ? "En ligne" : "Hors ligne"} · ${esc(STATUTS[d.statut])}</span></div>
                <button class="lien petit" type="button" data-fiche="${d.id}">Fiche</button></header>
            <div class="inconnu-colonnes">
                <dl class="fiche-champs">${indices.map(([k, v]) => `<dt>${esc(k)}</dt><dd>${esc(v)}</dd>`).join("")}</dl>
                <div class="inconnu-mesures"><section class="fiche-bloc"><h2>Liaison</h2>${Carte.liaisonHtml(d.id)}</section>
                <section class="fiche-bloc">${Carte.jourHtml(d.id) || "<h2>Présence</h2><p class='petit'>Pas encore de relevé.</p>"}</section></div>
            </div>
            <form class="inconnu-gestes" data-nommer-ici="${d.id}">
                <input type="text" name="nom" placeholder="Son nom : « Tablette du salon »" aria-label="Nom de l'appareil" autocomplete="off">
                <button class="btn btn-primaire" type="submit">Nommer</button>
                ${d.statut === "accepte" ? "" : `<button class="btn btn-secondaire" type="button" data-poser="accepte" data-id="${d.id}">Accepter</button>`}
                ${d.statut === "bloque" ? "" : `<button class="btn btn-danger" type="button" data-poser="bloque" data-id="${d.id}" ${d.blocage_refuse ? `disabled title="${esc(d.blocage_refuse)}"` : ""}>Bloquer</button>`}
            </form>
        </article>`;
    }).join("") || `<div class="carte tout-va"><span class="medaille">${Carte.genreHtml(null)}</span><h2>Tout le monde a un nom</h2><p class="secondaire">Un appareil inconnu apparaîtra ici dès le prochain scan.</p></div>`;
}

async function nommerIci(form) {
    const nom = form.elements.nom.value.trim();
    if (!nom) { form.elements.nom.focus(); return; }
    try {
        await api(`/api/devices/${form.dataset.nommerIci}`, { method: "PUT", body: JSON.stringify({ custom_name: nom }) });
    } catch (e) {
        if (!(e.corps && e.corps.connexion)) annoncer(e.message || "Modification impossible.", true);
        return;
    }
    annoncer(`C'est noté : « ${nom} ».`);
    document.activeElement.blur();
    rafraichir();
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
                    indisponible: "voulu, pas confirmé : interrupteur Livebox indisponible",
                    rien_a_faire: "déjà en place" };
const ORIGINES = { fiche: "depuis la fiche", ntfy: "depuis la notification", auto: "automatique",
                   strict: "auto (mode strict)", migration: "migration" };

// Avant le 28/12/2026, « rien à faire » était aussi enregistré quand l'interrupteur était indisponible.
const resultatDit = (g) => g.resultat === "rien_a_faire" && g.etat_ha && !["on", "off"].includes(g.etat_ha)
    ? "sans effet : interrupteur indisponible" : RESULTATS[g.resultat] || g.resultat;

async function chargerAcces(d) {
    const bloc = $("#fiche-acces");
    bloc.hidden = d.reseau !== "maison";
    if (bloc.hidden) return;
    $$("[data-statut]").forEach((b) => b.setAttribute("aria-pressed", String(b.dataset.statut === d.statut)));
    $("#fiche-acces-auto").hidden = !(d.statut === "bloque" && d.statut_auto);
    // Box et nœuds : le serveur refuse le blocage. Le bouton est grisé, et la raison écrite.
    const refus = d.statut !== "bloque" && d.blocage_refuse;
    $('[data-statut="bloque"]').disabled = Boolean(refus);
    $("#fiche-acces-refus").hidden = !refus;
    $("#fiche-acces-refus").textContent = refus ? `Blocage impossible : ${refus}.` : "";
    const reel = $("#fiche-acces-reel");
    reel.textContent = "Lecture de Home Assistant…";
    let a;
    try { a = await api(`/api/devices/${d.id}/acces`); } catch (e) { reel.textContent = "État indisponible."; return; }
    const r = a.reel;
    let texte;
    if (!a.ha_configure) texte = "Home Assistant n'est pas configuré : le statut est enregistré, rien n'est coupé.";
    else if (/^Pas d'interrupteur/.test(r.raison || "")) texte = d.statut === "bloque"
        ? "Blocage enregistré, pas encore appliqué : la Livebox n'a pas d'interrupteur pour cet appareil."
        : refus ? "La Livebox n'a pas d'interrupteur pour cet appareil." : "La Livebox n'a pas encore d'interrupteur pour cet appareil : un blocage serait enregistré, mais sans effet tant qu'elle n'en présente pas.";
    else if (r.raison) texte = r.raison + ".";
    else texte = r.etat === "off" ? "Livebox : accès Internet coupé." : r.etat === "on" ? "Livebox : accès Internet ouvert." : d.statut === "bloque"
        ? "Blocage non confirmé : la Livebox ne dit pas si l'accès est coupé. C'est courant quand elle ne voit plus l'appareil."
        : "La Livebox ne dit pas si l'accès est ouvert ou coupé. C'est courant quand elle ne voit plus l'appareil.";
    // Un blocage déjà en suspens s'appliquera seul. Sinon, un geste explicite le relance.
    const dernier = a.gestes[0], enSuspens = dernier && dernier.statut === "bloque" && ["indisponible", "entite_absente", "sans_ha"].includes(dernier.resultat);
    if (d.statut === "bloque" && enSuspens && r.etat !== "off") texte += " Laneyes le coupera dès que la Livebox le présentera de nouveau.";
    const relancer = a.ha_configure && d.statut === "bloque" && r.etat !== "off" && !enSuspens;
    reel.innerHTML = `<span class="point ${r.ecart ? "point-echec" : !["on", "off"].includes(r.etat) ? "point-attente" : r.etat === "off" ? "point-horsligne" : "point-enligne"}" aria-hidden="true"></span><span>${esc(texte)}` +
        (r.ecart ? `<br><span class="ecart">Écart : voulu « ${esc(STATUTS[a.statut])} », Home Assistant dit l'inverse.</span>` : "")
        + (relancer ? `<br><button class="btn btn-danger btn-petit" type="button" id="relancer-blocage">Réessayer le blocage</button>` : "") + "</span>";
    $("#fiche-gestes").innerHTML = a.gestes.length ? `<ul class="historique">${a.gestes.map((g) => `
        <li>
            <span class="mono">${esc(dateHeure(g.quand))}</span>
            <span>${esc(STATUTS[g.statut] || g.statut)}</span>
            <span class="secondaire">${esc(ORIGINES[g.origine] || g.origine)}${g.client ? ` · <span class="mono">${esc(g.client)}</span>` : ""}</span>
            <span class="changement ${g.resultat === "echec" ? "historique-ouvert" : ""}">${esc(resultatDit(g))}</span>
        </li>`).join("")}</ul>` : `<p class="vide-court">Aucun geste pour cet appareil.</p>`;
}

// Le même geste depuis la fiche et depuis « À identifier ». Bloquer se confirme toujours.
async function poserStatut(d, statut) {
    if (statut === "bloque" && !confirm(`Couper l'accès Internet de « ${nomAffiche(d)} » ? Il garde l'accès au réseau de la maison.`)) return null;
    try {
        const r = await api(`/api/devices/${d.id}/statut`, { method: "POST", body: JSON.stringify({ statut }) });
        annoncer(`${STATUTS[statut]} : ${RESULTATS[r.geste.resultat] || r.geste.resultat}.`, r.geste.resultat === "echec");
        rafraichir();
        return r.appareil;
    } catch (e) {
        if (!(e.corps && e.corps.connexion)) annoncer(e.message || "Modification impossible.", true);
        return null;
    }
}

async function changerStatut(statut, relance = false) {
    const d = etat.fiche;
    if (!d || (d.statut === statut && !relance)) return;
    const neuf = await poserStatut(d, statut);
    if (neuf) { etat.fiche = { ...d, ...neuf }; chargerAcces(etat.fiche); }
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

const jourDe = (iso) => dateUtc(iso).toLocaleDateString("fr-FR", { weekday: "long", day: "numeric", month: "long" });
const heureDe = (iso) => dateUtc(iso).toLocaleTimeString("fr-FR", { hour: "2-digit", minute: "2-digit" });

function titreJour(iso) {
    const j = jourDe(iso), hier = new Date(Date.now() - 86400000).toISOString();
    return j === jourDe(new Date().toISOString()) ? "Aujourd'hui" : j === jourDe(hier) ? "Hier" : j;
}

function parJour(liste, cle) {
    const jours = [];
    liste.forEach((e) => {
        const t = titreJour(e[cle]);
        if (!jours.length || jours[jours.length - 1][0] !== t) jours.push([t, []]);
        jours[jours.length - 1][1].push(e);
    });
    return jours;
}

function dureeAbsence(s) {
    return s < 5400 ? `${Math.round(s / 60)} min` : s < 172800 ? `${Math.round(s / 3600)} h` : `${Math.round(s / 86400)} j`;
}

// [genre pour la couleur, phrase, détail]
function raconter(e) {
    const nom = `<b>${esc(e.nom || "Appareil retiré")}</b>`;
    if (e.genre === "arrivee") return ["arrivee", `${nom} est apparu pour la première fois`, ""];
    if (e.genre === "depart") return ["depart", `${nom} n'est plus là`, "dernière réponse à cette heure"];
    if (e.genre === "retour") return ["retour", `${nom} est revenu`, e.absence_s ? `après ${dureeAbsence(e.absence_s)}` : ""];
    if (e.genre === "geste") {
        const mot = { bloque: "bloqué", accepte: "accepté", attente: "remis en attente" }[e.statut] || e.statut;
        return [e.statut === "bloque" ? "bloque" : "geste", `${nom} ${mot}`, `${ORIGINES[e.origine] || e.origine} · ${resultatDit(e)}`];
    }
    return ["alerte", esc(e.titre), esc(e.message || "")];
}

let evenementsJournal = [], journalComplet = false;
const FILTRES_JOURNAL = { tout: () => true, mouvements: (e) => ["arrivee", "depart", "retour"].includes(e.genre), gestes: (e) => e.genre === "geste", alertes: (e) => e.genre === "alerte" };

function afficherEvenements() {
    $$("[data-recit]").forEach((b) => b.setAttribute("aria-pressed", String(b.dataset.recit === etat.recit)));
    const liste = evenementsJournal.filter(FILTRES_JOURNAL[etat.recit]), montres = journalComplet ? liste : liste.slice(0, 25);
    $("#journal-evenements").innerHTML = (parJour(montres, "quand").map(([t, l]) => `<h3 class="jour">${esc(t)}</h3><ol class="recit">${l.map((e) => {
        const [genre, phrase, detail] = raconter(e);
        const corps = `<span class="mono">${heureDe(e.quand)}</span><i class="recit-point" aria-hidden="true"></i><span class="recit-texte"><span>${phrase}</span>${detail ? `<span class="petit">${detail}</span>` : ""}</span>`;
        return `<li data-genre="${genre}">${e.device_id ? `<button type="button" data-fiche="${e.device_id}">${corps}</button>` : `<div>${corps}</div>`}</li>`;
    }).join("")}</ol>`).join("") || `<p class="vide">Rien à raconter sur 7 jours dans ce filtre.</p>`)
        + (liste.length > montres.length ? `<button class="btn btn-secondaire" type="button" id="journal-plus">Voir les ${liste.length - montres.length} plus anciens</button>` : "");
}

// La remarque disparaît seule quand tout ce qui est montré est vérifié.
const dansLaFenetre = (iso, jours) => Boolean(iso) && Date.now() - dateUtc(iso).getTime() < jours * 86400000;

async function chargerJournal() {
    try {
        const [j, tableau] = await Promise.all([api("/api/journal"), api("/api/dashboard")]);
        evenementsJournal = j.evenements;
        $("#journal-regle").textContent = `Un appareil est dit parti après ${j.seuil_absences} scans rapides sans réponse${j.cadence_minutes ? `, soit environ ${j.seuil_absences * j.cadence_minutes} min` : ""}.`
            + (dansLaFenetre(j.fiable_depuis, j.jours) ? ` Présences vérifiées depuis le ${dateHeure(j.fiable_depuis)} : avant, un appareil parti pouvait rester affiché présent.` : "");
        afficherEvenements();
        dessinerCourbe(tableau.timeline);
        $("#liste-nouveaux").innerHTML = tableau.new_devices.map((d) => `
            <li class="ligne-liste">${pastille(d.is_online)}
                <button class="ligne-liste-texte" type="button" data-fiche="${d.id}">${celluleNom(d)}<span class="mono petit">${esc(ilYaPhrase(d.first_seen))}</span></button>
            </li>`).join("") || `<li class="vide">Aucun nouvel appareil depuis 7 jours.</li>`;
    } catch (e) {
        annoncer("Impossible de charger le journal.", true);
    }
    chargerScans();
}

async function chargerScans() {
    const params = new URLSearchParams({ limit: "100" });
    if (etat.journal === "quick" || etat.journal === "deep") params.set("type", etat.journal);
    if (etat.journal === "failed") params.set("status", "failed");
    let scans;
    try { scans = await api(`/api/events?${params}`); } catch (e) { annoncer("Impossible de charger les scans.", true); return; }
    $$("[data-journal]").forEach((b) => b.setAttribute("aria-pressed", String(b.dataset.journal === etat.journal)));
    $("#corps-journal").innerHTML = parJour(scans, "started_at").map(([t, l]) => `<tr class="jour-ligne"><th colspan="6" scope="colgroup">${esc(t)}</th></tr>` + l.map((e) => {
        const echec = e.status === "failed";
        return `<tr class="ligne-journal"${echec && e.message ? ` title="${esc(e.message.split("\n")[0])}"` : ""}>
            <td><span class="cellule-nom"><span class="point ${echec ? "point-echec" : "point-enligne"}" aria-hidden="true"></span><span class="mono">${heureDe(e.started_at)}</span>${echec ? `<span class="sr">échec</span>` : ""}</span></td>
            <td class="secondaire">${esc(TYPES[e.scan_type] || e.scan_type)}</td>
            <td class="mono discret">${esc(e.target || "—")}</td>
            <td class="nombre mono">${echec ? "—" : esc(e.hosts_found)}</td>
            <td class="nombre mono ${e.new_devices ? "" : "discret"}">${echec ? "—" : esc(e.new_devices)}</td>
            <td class="nombre mono secondaire">${esc(duree(e.duration_ms))}</td>
        </tr>`;
    }).join("")).join("") || `<tr><td colspan="6" class="vide">Aucun scan dans ce filtre.</td></tr>`;
}

function dateJM(iso) {
    return `${iso.slice(8)}/${iso.slice(5, 7)}`;
}

// Le dernier point est la journée en cours : tracé en pointillé, et jamais pris comme
// référence (son maximum n'est pas encore atteint). La comparaison se fait sur la
// dernière journée complète.
function dessinerCourbe(points) {
    const conteneur = $("#courbe");
    const valeurs = points.map((p) => p.hosts);
    const connues = valeurs.filter((v) => v != null);
    if (!connues.length) {
        conteneur.innerHTML = `<p class="vide">Pas encore de scan rapide sur les 7 derniers jours.</p>`;
        $("#courbe-ecart").textContent = "";
        return;
    }
    // Largeur réelle du conteneur : les graduations gardent 11 px, même sur téléphone.
    const L = Math.max(300, Math.round(conteneur.clientWidth || 760)), H = L < 500 ? 200 : 250;
    const g = 40, d = L < 500 ? 24 : 16, h = 24, b = 30;
    let min = Math.min(...connues), max = Math.max(...connues);
    const pas = Math.max(1, Math.ceil((max - min + 2) / 4 / 5) * 5);
    min = Math.max(0, Math.floor((min - 1) / pas) * pas);
    max = min + pas * 4;
    const x = (i) => g + (i * (L - g - d)) / (points.length - 1);
    const y = (v) => h + ((max - v) * (H - h - b)) / (max - min);
    const iJour = points.length - 1;

    const grille = [0, 1, 2, 3, 4].map((k) => {
        const v = min + k * pas;
        return `<line x1="${g}" y1="${y(v)}" x2="${L - d}" y2="${y(v)}"/><text x="${g - 10}" y="${y(v) + 4}" text-anchor="end">${v}</text>`;
    }).join("");

    // Journées complètes : trait plein ; une journée sans scan coupe la courbe.
    const segments = [];
    let courant = [];
    points.slice(0, iJour).forEach((p, i) => {
        if (p.hosts == null) { if (courant.length) segments.push(courant); courant = []; }
        else courant.push([x(i), y(p.hosts)]);
    });
    if (courant.length) segments.push(courant);
    const traces = segments.map((seg) => {
        const pts = seg.map(([a, c]) => `${a},${c}`).join(" ");
        const aire = seg.length > 1 ? `<polygon class="courbe-aire" points="${pts} ${seg[seg.length - 1][0]},${H - b} ${seg[0][0]},${H - b}"/>` : "";
        return `${aire}<polyline class="courbe-ligne" points="${pts}"/>`;
    }).join("");

    // Journée en cours : pointillé depuis la veille, point creux et libellé.
    const jour = points[iJour];
    let enCours = "";
    if (jour.hosts != null) {
        const veille = points[iJour - 1];
        const depart = veille && veille.hosts != null ? `<line class="courbe-en-cours" x1="${x(iJour - 1)}" y1="${y(veille.hosts)}" x2="${x(iJour)}" y2="${y(jour.hosts)}"/>` : "";
        enCours = `${depart}<circle class="courbe-point-en-cours" cx="${x(iJour)}" cy="${y(jour.hosts)}" r="4"/>`;
    }

    // Dernier point d'une journée complète, mis en avant.
    const complets = points.slice(0, iJour).map((p, i) => ({ ...p, i })).filter((p) => p.hosts != null);
    const premier = complets[0];
    const dernier = complets[complets.length - 1];
    const pointPlein = dernier ? `<circle class="courbe-point" cx="${x(dernier.i)}" cy="${y(dernier.hosts)}" r="4"/>` : "";

    const etiquettes = points.map((p, i) => {
        const [, mois, j] = p.date.split("-");
        if (L < 500 && i % 2 && i !== iJour) return "";
        return `<text x="${x(i)}" y="${H - 6}" text-anchor="middle">${i === 0 ? `${j}/${mois}` : j}</text>`;
    }).join("");

    const morceaux = [];
    if (premier) morceaux.push(`${premier.hosts} le ${dateJM(premier.date)}`);
    if (dernier && dernier !== premier) morceaux.push(`${dernier.hosts} le ${dateJM(dernier.date)}`);
    if (jour.hosts != null) morceaux.push(`${jour.hosts} aujourd'hui, journée en cours`);
    conteneur.innerHTML = `<svg class="courbe" viewBox="0 0 ${L} ${H}" role="img" aria-label="${esc("Maximum d'appareils en ligne par jour : " + morceaux.join(", "))}">
        <g class="courbe-grille">${grille}</g>${traces}${enCours}${pointPlein}
        <g class="courbe-axe">${etiquettes}</g></svg>
        ${jour.hosts != null ? `<p class="courbe-legende"><svg aria-hidden="true" width="24" height="8"><line class="courbe-en-cours" x1="2" y1="4" x2="22" y2="4"/></svg>Aujourd'hui, en cours : ${jour.hosts} pour l'instant</p>` : ""}`;

    if (premier && dernier && dernier !== premier) {
        const ecart = dernier.hosts - premier.hosts;
        $("#courbe-ecart").textContent =
            `${ecart > 0 ? "+" : ecart < 0 ? "−" : "±"}${Math.abs(ecart)} du ${dateJM(premier.date)} au ${dateJM(dernier.date)}`;
    } else {
        $("#courbe-ecart").textContent = "";
    }
}

// --- Câblage --------------------------------------------------------------

function rafraichir() {
    if (etat.vue === "appareils") chargerAppareils();
    else if (etat.vue === "a-identifier") chargerAIdentifier();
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
    const seg = ev.target.closest(".segments [data-etat]");  // pas la fiche, qui porte aussi data-etat
    if (seg) { etat.filtreEtat = seg.dataset.etat; majSegments(); chargerAppareils(); return; }
    const poser = ev.target.closest("[data-poser]");
    if (poser) {
        const nom = poser.closest("article").querySelector("h2").textContent;
        poserStatut({ id: poser.dataset.id, nom_affiche: nom }, poser.dataset.poser);
        return;
    }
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
    if (j) { etat.journal = j.dataset.journal; chargerScans(); return; }
    const recit = ev.target.closest("[data-recit]");
    if (recit) { etat.recit = recit.dataset.recit; journalComplet = false; afficherEvenements(); return; }
    if (ev.target.closest("#relancer-blocage")) { changerStatut("bloque", true); return; }
    if (ev.target.closest("#journal-plus")) { journalComplet = true; afficherEvenements(); }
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
$("#tri-mobile").addEventListener("change", (ev) => {
    const [cle, sens] = ev.target.value.split(":");
    etat.tri = cle ? { cle, sens: +sens } : null;
    chargerAppareils();
});
document.addEventListener("submit", (ev) => {
    if (ev.target.matches("[data-nommer-ici]")) { ev.preventDefault(); nommerIci(ev.target); }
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
