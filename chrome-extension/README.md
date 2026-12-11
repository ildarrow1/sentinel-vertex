# Sentinel Vertex

Extension Chrome (Manifest V3) de protection en ligne : HTTPS obligatoire, blocage des pubs et traqueurs, détection d'hameçonnage, téléchargements confirmés par code et gestion des cookies. **Tout est traité localement** : aucun compte, aucun serveur, aucune télémétrie.

**Version** : 1.2.0 · **Chrome minimum** : 114 · **Langue de l'interface** : français

## Fonctionnalités

| Domaine | Ce que fait l'extension |
|---|---|
| **HTTPS obligatoire** | Bloque les pages et sous-ressources en HTTP (exceptions : `localhost`, `127.0.0.1` et vos domaines autorisés). La page de blocage propose « Essayer en HTTPS ». |
| **Pubs et traqueurs** | Blocage par liste de domaines (liste intégrée + listes distantes HTTPS au format hosts, domaines ou règles `||domaine^`), domaines personnalisés, liste blanche et exceptions par site. Jusqu'à 100 000 domaines. |
| **Hameçonnage** | Flux OpenPhish (activé par défaut) et PhishTank (optionnel), flux personnalisés, alertes sur les adresses sosies (homoglyphes, punycode, marques imitées) et sur les domaines très récents (via RDAP, seuil réglable, 14 jours par défaut). |
| **Téléchargements** | Chaque téléchargement est suspendu jusqu'à confirmation par code. Analyse du vrai type de fichier par signature (exécutable déguisé en image, double extension, etc.) et mise en quarantaine des fichiers déguisés. |
| **Cookies** | Blocage des cookies tiers, nettoyage automatique, liste de domaines à conserver, suppression en un clic par site. |
| **Confidentialité** | Mode « durcissement » optionnel : WebRTC, audit des liens, Do Not Track, Topics, FLEDGE et mesure publicitaire. |
| **Transparence** | Popup par site (domaines tiers, requêtes bloquées, cookies, réputation), tableau de bord avec statistiques et journal des 40 derniers événements, outil de test d'adresse. |

## Installation (mode développeur)

1. Téléchargez ou clonez ce dépôt.
2. Ouvrez `chrome://extensions` et activez le **Mode développeur**.
3. Cliquez sur **Charger l'extension non empaquetée** et sélectionnez le dossier contenant `manifest.json`.
4. Épinglez l'icône Sentinel Vertex dans la barre d'outils.

## Utilisation

- **Popup** : active ou coupe la protection, les trois protections principales et le blocage sur le site courant, avec suppression des cookies du site.
- **Tableau de bord** (bouton du popup ou page d'options) : listes, flux d'hameçonnage, cookies, confidentialité, statistiques et journal.
- **PhishTank** : sans clé, les téléchargements sont limités. Après inscription sur phishtank.com, remplacez l'adresse du flux par `https://data.phishtank.com/data/VOTRE_CLE/online-valid.csv` dans le tableau de bord. La clé reste dans les réglages locaux de votre navigateur et ne figure nulle part dans le code.

## Permissions

| Permission | Pourquoi |
|---|---|
| `declarativeNetRequest`, `webRequest` | Bloquer les requêtes (HTTP, pubs, hameçonnage) et compter les blocages. |
| `webNavigation` | Analyser les adresses avant l'ouverture d'une page. |
| `downloads` | Suspendre et vérifier les téléchargements. |
| `cookies` | Lister, bloquer et supprimer les cookies. |
| `privacy` | Réglages de confidentialité de Chrome. |
| `storage`, `unlimitedStorage` | Réglages, statistiques et index locaux des flux d'hameçonnage. |
| `alarms` | Mise à jour périodique des listes (3 jours) et des flux d'hameçonnage (12 h). |
| `notifications` | Prévenir lors d'un blocage de téléchargement. |
| `<all_urls>` | Nécessaire pour agir sur tous les sites. |

## Données et vie privée

- Réglages et statistiques sont stockés **localement** (`chrome.storage`). Rien n'est envoyé à l'auteur.
- Connexions réseau émises par l'extension, et seulement celles-ci :
  - téléchargement des listes de blocage que vous ajoutez (HTTPS uniquement) ;
  - téléchargement des flux d'hameçonnage activés (OpenPhish par défaut, PhishTank si vous l'activez) ;
  - requêtes RDAP vers les serveurs d'enregistrement officiels (annuaire `data.iana.org`) pour estimer l'âge d'un domaine, désactivables dans les réglages ;
  - lecture des premiers octets d'un fichier en cours de téléchargement pour en vérifier le type.
- Les flux d'hameçonnage sont comparés **en local** : vos adresses visitées ne sont jamais envoyées à un service tiers.

## Structure du projet

```
manifest.json        Déclaration de l'extension (MV3)
background.js        Service worker : règles réseau, flux, téléchargements, cookies, confidentialité
lib.js               Réglages par défaut, lecture des listes, utilitaires domaines et cookies
analysis.js          Analyse d'adresses : sosies, punycode, marques
brands.js            Marques surveillées pour la détection de sosies
feeds.js             Lecture, indexation et correspondance des flux d'hameçonnage
files.js             Détection du vrai type d'un fichier par signature
popup.*              Popup de la barre d'outils
dashboard.*          Tableau de bord (page d'options)
blocked.*            Page affichée lors d'un blocage
confirm.*            Fenêtre de confirmation des téléchargements
lists/               builtin.txt (pubs/traqueurs) et popular.txt (sites populaires jamais bloqués en entier)
brand/, icons/       Logos et icônes
fonts/               Space Grotesk (licence OFL incluse)
```

## Limites

- Les protections reposent sur des listes : elles ne détectent pas tout, notamment une attaque très récente absente des flux.
- Le blocage HTTP peut casser d'anciens sites sans HTTPS : ajoutez-les aux exceptions si nécessaire.

## Licences et crédits

- Police **Space Grotesk** © The Space Grotesk Project Authors, licence SIL OFL 1.1 (voir `fonts/LICENSE-SpaceGrotesk-OFL.txt`).
- Flux **OpenPhish** : usage non commercial uniquement. **PhishTank** : soumis à ses propres conditions.
- Ajoutez ici la licence de votre extension (par exemple MIT) avant publication.
