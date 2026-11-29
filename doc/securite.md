# Sécurité de Laneyes (V4, 29/11/2026)

## Ce qui est ouvert, ce qui est fermé

| Accès | Qui peut | Protection |
|---|---|---|
| Consultation (pages, `/api/devices`, `/api/dashboard`…) | LAN, Tailscale, cluster | Liste blanche de l'ingress (patch 18 d'ops) |
| `/api/presence`, `/metrics` | idem, et Home Assistant ou Prometheus en direct sur `:5000` | Lecture seule |
| **Écritures** : nommer, archiver, surveiller, accepter, bloquer, lancer un scan, silence | Une personne **connectée** | Session par mot de passe, anti-CSRF, chemin réseau (voir plus bas) |
| Boutons Accepter / Bloquer des notifications ntfy | Le téléphone qui a reçu la notification | Jeton signé, à usage unique, 24 h (voir plus bas) |

## Écritures

1. **Anti-CSRF** : une requête de navigateur doit venir de Laneyes lui-même : `Origin` égal à l'hôte, sinon `Sec-Fetch-Site` à `same-origin`. Une page d'un autre site ouverte sur un poste du LAN ne peut donc rien poster.
2. **Chemin réseau** (couche de plus, on ne compte pas dessus) : l'adresse TCP doit être l'InternalIP d'un des nœuds k3s (lue dans l'API Kubernetes) ou la boucle locale. Si `LANEYES_INGRESS_SECRET` est posée, l'en-tête `X-Laneyes-Ingress` devient obligatoire.
3. **Session** : `LANEYES_MOT_DE_PASSE` et `SECRET_KEY`, dans le Secret `laneyes-auth`.
   - Le cookie est HttpOnly, Secure et SameSite=Strict, valable 12 h.
   - Au plus 5 essais de connexion par 15 min et par adresse.
   - Les comparaisons se font en temps constant.

**Sans** `SECRET_KEY` solide (absente, connue comme `laneyes-dev-key` ou `change-me-in-production`, ou de moins de 32 caractères) **ou sans** `LANEYES_MOT_DE_PASSE`, toutes les écritures sont refusées. Le démarrage le signale une fois dans les logs, et la clé n'est jamais remplacée par une valeur connue. `LANEYES_ECRITURE_LOCALE=1` (tests, poste de dev seulement) permet les écritures en boucle locale.

## Limites connues (à ne pas oublier)

- **Le chemin réseau ne prouve presque rien** (relevé d'ops, 29/11) :
  - un **processus en réseau hôte sur un nœud** passe le filtre d'adresse : Home Assistant sur rpi4-worker2 (.33), Pi-hole et Laneyes sur rpi4-worker (.50), node-exporter… ;
  - **tout pod** du cluster passe aussi, car flannel masque `10.42.0.0/16` derrière l'IP de son nœud ;
  - un **poste du LAN** qui ajoute une route vers `10.43.0.0/16` par un nœud passe aussi, car kube-proxy le masque (hypothesis d'ops, non testée).

  C'est pourquoi la **session est obligatoire** : le filtre d'adresse n'est qu'une couche de plus.
- **Un seul mot de passe** pour tout le monde. Le journal des gestes donne l'origine (fiche, ntfy, auto) et l'adresse du client, pas le nom d'une personne.
- **Boutons ntfy** :
  - qui peut lire le topic ntfy (protégé par jeton) **et** joindre Laneyes (LAN ou Tailscale) peut accepter ou bloquer **l'appareil de cette notification**, une fois, dans les 24 h ;
  - le jeton est dans l'en-tête `Authorization`, pas dans l'URL : il n'apparaît pas dans les journaux de l'ingress ;
  - la clé `LANEYES_ACTIONS_KEY` (32 caractères au moins) se change sans rien casser, à ceci près que les boutons déjà envoyés deviennent invalides.
- **Blocage par la Livebox** : il coupe l'accès **Internet** (contrôle parental ToD), pas le LAN (hypothesis, à mesurer pendant l'essai témoin). Un appareil à **MAC aléatoire** change de clé et échappe au blocage.
- **Home Assistant** : le jeton de l'utilisateur `laneyes` (non administrateur) peut appeler n'importe quel service de HA, pas seulement les interrupteurs livebox. HA ne permet pas de restreindre un jeton à une seule intégration.
