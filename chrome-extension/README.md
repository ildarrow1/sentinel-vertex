<div align="center">

<img src="docs/banner.svg" alt="Sentinel Vertex — protection en ligne pour Chrome" width="100%">

<br>

![Version](https://img.shields.io/badge/version-1.3.0-2DD4BF?style=for-the-badge&labelColor=0B1220)
![Manifest](https://img.shields.io/badge/Manifest-V3-2DD4BF?style=for-the-badge&labelColor=0B1220)
![Chrome](https://img.shields.io/badge/Chrome-120%2B-2DD4BF?style=for-the-badge&labelColor=0B1220)
![Télémétrie](https://img.shields.io/badge/télémétrie-aucune-2DD4BF?style=for-the-badge&labelColor=0B1220)
![Interface](https://img.shields.io/badge/interface-français-2DD4BF?style=for-the-badge&labelColor=0B1220)

**HTTPS obligatoire · blocage des pubs et traqueurs · anti-hameçonnage · téléchargements confirmés par code · anti-empreinte · cookies maîtrisés**

*Tout est traité localement : aucun compte, aucun serveur, aucune télémétrie.*

</div>

---

## Aperçu

<table>
<tr>
<td width="34%" align="center"><img src="docs/popup.png" alt="Fenêtre de l'extension avec score de sécurité"><br><sub><b>La fenêtre de l'extension</b><br>score de sécurité du site, tiers bloqués, bascules et pause</sub></td>
<td width="66%" align="center"><img src="docs/dashboard.png" alt="Tableau de bord"><br><sub><b>Le tableau de bord</b> (données de démonstration)<br>état de la protection, statistiques, activité sur 7 jours</sub></td>
</tr>
</table>

<table>
<tr>
<td width="50%" align="center"><img src="docs/telechargement.png" alt="Confirmation de téléchargement"><br><sub><b>Téléchargement retenu</b><br>un faux « .pdf » qui est un exécutable est détecté</sub></td>
<td width="50%" align="center"><img src="docs/alerte.png" alt="Alerte adresse piégée"><br><sub><b>Adresse piégée</b><br>imitation d'un site connu repérée avant l'ouverture</sub></td>
</tr>
</table>

## Fonctionnalités

| | Protection | Ce que fait l'extension |
|---|---|---|
| 🔒 | **HTTPS obligatoire** | Bloque les pages, sous-ressources et WebSockets (`ws://`) en clair, avec une page d'avertissement et un bouton « Essayer en HTTPS ». Mode alternatif : **passage automatique en HTTPS**. Exceptions : `localhost`, `127.0.0.1` et vos domaines autorisés. |
| 🚫 | **Pubs et traqueurs** | Blocage par liste de domaines : liste intégrée (publicité, suivi, cryptominage) et listes distantes HTTPS (formats hosts ou domaines). **Listes recommandées en un clic** : StevenBlack, Peter Lowe, URLhaus, HaGeZi. |
| 🔗 | **Liens propres** | Retire `utm_*`, `fbclid`, `gclid`, `msclkid`… des adresses ouvertes, avant même l'envoi de la requête. |
| 🧬 | **Anti-empreinte** *(optionnel)* | Bruit invisible sur les lectures canvas et audio, carte graphique WebGL masquée, cœurs et mémoire arrondis. Désactivable site par site. |
| 🎣 | **Hameçonnage** | Flux OpenPhish (par défaut), PhishTank (optionnel) et flux personnalisés ; alertes sur les adresses sosies (homoglyphes, punycode, marques imitées) et sur les domaines très récents (RDAP, 14 jours par défaut). |
| ⬇️ | **Téléchargements** | Chaque téléchargement est retenu jusqu'à la saisie d'un code. Analyse du vrai type du fichier par signature (exécutable déguisé, double extension) et refus automatique des fichiers déguisés. |
| 🍪 | **Cookies** | Cookies tiers bloqués, nettoyage au démarrage, domaines à conserver, suppression en un clic par site. |
| 🛡️ | **Confidentialité** | Durcissement optionnel : WebRTC, audit des liens, Do Not Track, Topics, Protected Audience, mesure publicitaire. |
| ⏸️ | **Pause** | 15 minutes, 1 heure ou 24 heures, reprise automatique. Raccourci <kbd>Alt</kbd>+<kbd>Maj</kbd>+<kbd>S</kbd>. |
| 🔎 | **Transparence** | Score de sécurité par site, domaines tiers, requêtes bloquées, cookies, réputation ; statistiques sur 30 jours, journal des événements, outil de test d'adresse et clic droit **« Analyser ce lien »**. |
| 💾 | **Sauvegarde** | Export et import de vos réglages (fichier JSON validé à l'import), réinitialisation. |

## Installation

1. **Téléchargez** ou clonez ce dépôt.
2. Ouvrez `chrome://extensions` et activez le **Mode développeur**.
3. Cliquez sur **Charger l'extension non empaquetée** et choisissez le dossier [`V1.3.0/sentinel-vertex`](V1.3.0/sentinel-vertex) (celui qui contient `manifest.json`).
4. Épinglez l'icône **Sentinel Vertex** dans la barre d'outils.

> Chrome 120 ou plus récent est requis. Pour mettre à jour depuis une version précédente, rechargez l'extension depuis `chrome://extensions` après avoir remplacé le dossier.

## Utilisation

- **Fenêtre de l'extension** : interrupteur général, six protections en un clic, protection du site courant, suppression de ses cookies, pause rapide.
- **Tableau de bord** (bouton de la fenêtre ou page d'options) : huit rubriques — vue d'ensemble, pubs et domaines, confidentialité, cookies, mes données, téléchargements et HTTP, hameçonnage et fichiers, réglages.
- **PhishTank** : sans clé, les téléchargements sont limités. Après inscription sur phishtank.com, remplacez l'adresse du flux par `https://data.phishtank.com/data/VOTRE_CLE/online-valid.csv` dans le tableau de bord. La clé reste dans les réglages locaux de votre navigateur et ne figure nulle part dans le code.
- **Raccourcis** : <kbd>Alt</kbd>+<kbd>Maj</kbd>+<kbd>V</kbd> ouvre l'extension, <kbd>Alt</kbd>+<kbd>Maj</kbd>+<kbd>S</kbd> met en pause une heure ou réactive. Modifiables dans `chrome://extensions/shortcuts`.

## Permissions

| Permission | Pourquoi |
|---|---|
| `declarativeNetRequest`, `webRequest` | Bloquer les requêtes (HTTP, pubs, hameçonnage), nettoyer les liens et compter les blocages. |
| `webNavigation` | Analyser les adresses avant l'ouverture d'une page. |
| `downloads` | Suspendre et vérifier les téléchargements. |
| `cookies` | Lister, bloquer et supprimer les cookies. |
| `privacy` | Réglages de confidentialité de Chrome. |
| `storage`, `unlimitedStorage` | Réglages, statistiques et index locaux des flux d'hameçonnage. |
| `alarms` | Mise à jour des listes (3 jours) et des flux (12 h), reprise après une pause. |
| `notifications` | Prévenir lors d'un blocage de téléchargement ou d'une analyse de lien. |
| `scripting` | Injecter le script anti-empreinte, uniquement si vous l'activez. |
| `contextMenus` | Le menu clic droit « Analyser ce lien ». |
| `<all_urls>` | Nécessaire pour agir sur tous les sites. |

## Données et vie privée

Réglages et statistiques sont stockés **localement** (`chrome.storage`). Rien n'est envoyé à l'auteur.

Les seules connexions réseau émises par l'extension :

- téléchargement des listes de blocage que vous ajoutez (HTTPS uniquement) ;
- téléchargement des flux d'hameçonnage activés (OpenPhish par défaut, PhishTank si vous l'activez) ;
- requêtes RDAP vers les registres officiels (annuaire `data.iana.org`) pour estimer l'âge d'un domaine, désactivables dans les réglages ;
- lecture des premiers octets d'un fichier en cours de téléchargement pour en vérifier le type.

Les flux d'hameçonnage sont comparés **en local** : vos adresses visitées ne sont jamais envoyées à un service tiers.

## Structure du projet

```text
V1.3.0/sentinel-vertex/
├── manifest.json     Déclaration de l'extension (MV3)
├── background.js     Service worker : règles réseau, flux, téléchargements, cookies, pause, confidentialité
├── lib.js            Réglages par défaut, écriture sûre, validation des imports, utilitaires
├── analysis.js       Analyse d'adresses : sosies, punycode, marques
├── brands.js         Marques surveillées pour la détection de sosies
├── feeds.js          Lecture, indexation et correspondance des flux d'hameçonnage
├── files.js          Détection du vrai type d'un fichier par signature
├── score.js          Calcul du score de sécurité d'un site
├── fp.js             Anti-empreinte (injecté dans les pages)
├── icons.js          Jeu d'icônes de l'interface
├── popup.*           Fenêtre de la barre d'outils
├── dashboard.*       Tableau de bord (page d'options)
├── blocked.*         Page affichée lors d'un blocage
├── confirm.*         Fenêtre de confirmation des téléchargements
├── style.css         Charte graphique commune
├── lists/            builtin.txt (pubs/traqueurs) et popular.txt (sites populaires jamais bloqués en entier)
├── brand/, icons/    Logos et icônes
└── fonts/            Space Grotesk (licence OFL incluse)
```

## Limites

- Les protections reposent sur des listes : elles ne détectent pas tout, notamment une attaque très récente absente des flux.
- Le blocage HTTP peut casser d'anciens sites sans HTTPS : ajoutez-les aux exceptions. En mode « passage automatique », un site sans HTTPS ne s'ouvre pas.
- L'anti-empreinte peut gêner certains sites de dessin ou de retouche photo : désactivez-le pour eux depuis la fenêtre de l'extension.

## Historique

Le détail des changements est dans [`V1.3.0/CHANGELOG.md`](V1.3.0/CHANGELOG.md). La version précédente reste disponible dans [`V1.2.0`](V1.2.0/sentinel-vertex).

## Licences et crédits

- Police Space Grotesk © The Space Grotesk Project Authors, licence SIL OFL 1.1 (voir `fonts/LICENSE-SpaceGrotesk-OFL.txt`).
- Flux OpenPhish : usage non commercial uniquement. PhishTank : soumis à ses propres conditions.
