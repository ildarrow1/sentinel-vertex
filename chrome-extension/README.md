<div align="center">

<img src="docs/banner.svg" alt="Sentinel Vertex, protection en ligne pour Chrome" width="100%">

<br>

![Version](https://img.shields.io/badge/version-1.4.0-2DD4BF?style=for-the-badge&labelColor=0B1220)
![Manifest](https://img.shields.io/badge/Manifest-V3-2DD4BF?style=for-the-badge&labelColor=0B1220)
![Chrome](https://img.shields.io/badge/Chrome-120%2B-2DD4BF?style=for-the-badge&labelColor=0B1220)
![Télémétrie](https://img.shields.io/badge/télémétrie-aucune-2DD4BF?style=for-the-badge&labelColor=0B1220)
![Interface](https://img.shields.io/badge/interface-français-2DD4BF?style=for-the-badge&labelColor=0B1220)

**Les listes arrêtent les pièges connus. Sentinel Vertex repère aussi les nouveaux, en examinant la page elle-même.**

*Tout est analysé sur votre ordinateur : aucun compte, aucun serveur, aucune télémétrie.*

[Protections](#protections) · [Installation](#installation) · [Mise à jour](#mise-à-jour-depuis-la-13) · [Vie privée](#données-et-vie-privée) · [Limites](#limites) · [Changements](V1.4.0/CHANGELOG.md)

</div>

---

## Aperçu

<table>
<tr>
<td width="50%" align="center"><img src="docs/fausse-page.png" alt="Fausse page de connexion bloquée"><br><sub><b>Fausse page de connexion</b><br>ce qu'elle prétend être ne correspond pas à son adresse</sub></td>
<td width="50%" align="center"><img src="docs/clickfix.png" alt="Commande piégée bloquée"><br><sub><b>Commande piégée (ClickFix)</b><br>le faux CAPTCHA est arrêté avant le presse-papiers</sub></td>
</tr>
</table>

<table>
<tr>
<td width="33%" align="center"><img src="docs/popup.png" alt="Fenêtre de l'extension"><br><sub><b>Fenêtre de l'extension</b><br>score du site, traqueurs, cookies, pause</sub></td>
<td width="33%" align="center"><img src="docs/telechargement.png" alt="Confirmation d'un téléchargement"><br><sub><b>Téléchargement retenu</b><br>rien n'est enregistré sans votre code</sub></td>
<td width="34%" align="center"><img src="docs/bilan.png" alt="Bilan de sécurité"><br><sub><b>Bilan de sécurité</b><br>ce qui manque, corrigé en un clic</sub></td>
</tr>
</table>

<div align="center"><img src="docs/dashboard.png" alt="Tableau de bord" width="92%"><br><sub><b>Tableau de bord</b> (données de démonstration)</sub></div>

## Protections

### Contre les pièges

| | Protection | Ce que fait l'extension |
|:-:|---|---|
| 🎣 | **Fausses pages de connexion** | Dès qu'une page demande un mot de passe, un code, une carte ou une phrase secrète, compare ce qu'elle prétend être (titre, logos, liens) à ce qu'elle est (adresse, âge, hébergeur). Repère aussi un champ déguisé, un formulaire caché, une page glissée dans un site piraté ou une pièce jointe HTML. 204 marques et services surveillés. Ne lit jamais ce que vous tapez. |
| 📋 | **Commandes piégées** (ClickFix) | Arrête la copie d'une commande dangereuse avant le presse-papiers et explique ce qu'elle aurait fait, même sur un site connu qui vient d'être piraté. Rétablit aussi un IBAN ou une adresse de cryptomonnaie remplacés pendant la copie. |
| 🌐 | **Adresses trompeuses** | Lettres imitées, sous-domaines du type `paypal.com.autre-site.net`, marque accolée à « connexion » ou « livraison », faux `gouv.fr`. Contrôlées aussi après chaque redirection. |
| 📅 | **Sites créés hier** | Prévient quand un site peu connu a été enregistré il y a moins de 14 jours (réglable). |
| 🔗 | **Liens trompeurs** | Un lien qui affiche une adresse et en ouvre une autre est arrêté au clic, y compris dans une messagerie web. |
| ☎️ | **Arnaques** | Faux support technique, fausse mise à jour de Chrome, « Cliquez sur Autoriser pour continuer ». |
| 🖥️ | **Programmes lancés par un site** | Bloque `search-ms:`, `ms-msdt:` et similaires. Demande votre accord avant qu'un site inconnu ouvre AnyDesk, TeamViewer ou Office. |
| 📤 | **Vol de données** | Coupe les envois vers un robot Telegram ou un salon Discord, utilisés par les kits d'hameçonnage. |
| 🚨 | **Sites signalés** | Environ 135 000 adresses dangereuses, mises à jour chaque jour et comparées sur votre ordinateur. |

### Contre les fichiers dangereux

Chaque téléchargement est retenu jusqu'à la saisie d'un code à 4 chiffres. Avant cela, l'extension lit quelques dizaines de Ko du fichier, sans le télécharger en entier, et cherche :

- un programme déguisé en document (`facture.pdf.exe`, faux `.pdf`, nom truqué) ;
- le contenu des archives ZIP : raccourci piégé, script, programme caché, archive protégée par mot de passe ;
- des macros cachées, un PDF qui lance un programme, une page web qui fabrique un fichier ;
- un faux installeur : 59 logiciels courants sont comparés à leur site officiel ;
- un site d'origine douteux : signalé, tout récent, adresse IP brute, hébergeur anonyme.

Les fichiers clairement piégés sont refusés d'office. En cas de doute, la fiche **VirusTotal** s'ouvre en un clic : seule l'empreinte est transmise, jamais le fichier.

### Navigation et vie privée

| | Protection | Ce que fait l'extension |
|:-:|---|---|
| 🔒 | **HTTPS obligatoire** | Ouvre les adresses `http://` en `https://`. Si le site ne le propose pas, une page vous prévient et vous laisse choisir. |
| 🚫 | **Pubs et traqueurs** | Environ 100 000 domaines bloqués par défaut, autres listes en un clic, vos propres listes. |
| 🏠 | **Réseau local** | Empêche un site de sonder votre box, vos appareils ou un programme de votre PC. |
| 🧹 | **Liens propres** | Retire `utm_*`, `fbclid`, `gclid`… avant l'envoi de la requête. |
| 🧬 | **Anti-empreinte** *(option)* | Brouille canvas, audio et carte graphique ; remplace les caractéristiques de la machine par des valeurs courantes. |
| 🍪 | **Cookies** | Cookies tiers bloqués *(option)*, nettoyage au démarrage *(option)*, suppression par site. |
| 🛡️ | **Chrome durci** *(option)* | WebRTC, préchargement, Topics, Protected Audience, mesure publicitaire, signal GPC. |

### Trois niveaux, un clic

| Niveau | Pour qui | En plus |
|---|---|---|
| **Équilibré** *(par défaut)* | Tout le monde | Toutes les protections contre les attaques |
| **Renforcé** | Usage prudent | Cookies tiers bloqués, Chrome durci, domaines de moins de 30 jours signalés |
| **Maximal** | Usage exposé | Anti-empreinte, domaines de moins de 60 jours signalés |

### Outils intégrés

Le tableau de bord permet de **vérifier un lien** sans l'ouvrir (même raccourci), une **commande** trouvée sur un site, un **fichier** de votre ordinateur ou un **mot de passe** (fuites connues), et de **générer** un mot de passe solide. Le **bilan de sécurité** vérifie aussi que Chrome est à jour et, si vous le demandez, examine vos autres extensions.

## Installation

1. **Téléchargez** ce dépôt (bouton vert **Code**, puis **Download ZIP**) et décompressez-le.
2. Ouvrez `chrome://extensions` et activez le **Mode développeur** en haut à droite. Laissez-le activé, sinon Chrome désactive l'extension.
3. Cliquez sur **Charger l'extension non empaquetée** et choisissez le dossier [`V1.4.0/sentinel-vertex`](V1.4.0/sentinel-vertex), celui qui contient `manifest.json`.
4. Épinglez l'icône **Sentinel Vertex** dans la barre d'outils.

**Deux réglages à vérifier**, dans `chrome://extensions` → Sentinel Vertex → **Détails** :

- *Autoriser l'accès aux URL de fichiers* : contrôle les fichiers une fois enregistrés et les pièces jointes HTML.
- *Autoriser en navigation privée* : vous protège aussi dans les fenêtres privées.

### Mise à jour depuis la 1.3

1. Dans la 1.3 : **Tableau de bord → Réglages → Exporter mes réglages**.
2. Dans `chrome://extensions`, **supprimez** l'ancienne version. Deux versions actives demanderaient chacune un code.
3. Chargez la 1.4, puis **Réglages → Importer un fichier**.

La 1.4 a un identifiant fixe : Chrome la voit comme une nouvelle extension. C'est la dernière fois, les versions suivantes garderont vos réglages.

## Un site ne marche plus ?

- **Ce site seulement** : ouvrez la fenêtre de l'extension et désactivez « Protection sur ce site ». Les sites signalés comme dangereux restent bloqués.
- **Pour un moment** : pause de 15 minutes, 1 heure ou 24 heures, avec reprise automatique.
- **Raccourcis** : <kbd>Alt</kbd>+<kbd>Maj</kbd>+<kbd>V</kbd> ouvre l'extension, <kbd>Alt</kbd>+<kbd>Maj</kbd>+<kbd>S</kbd> met en pause une heure ou réactive.

## Données et vie privée

Réglages et statistiques restent **sur votre ordinateur**. Les adresses que vous visitez ne sont envoyées à aucun service de réputation. En navigation privée, aucun nom de site n'est écrit sur le disque.

L'extension se connecte uniquement pour :

| Quand | Vers | Ce qui est transmis |
|---|---|---|
| Chaque jour | GitHub (HaGeZi, OpenPhish), jsDelivr en secours, Red Flag Domains, vos listes | Rien : simple téléchargement des listes |
| Site peu connu ouvert | Annuaire IANA, puis registre officiel du domaine (RDAP) | Le nom du domaine (désactivable) |
| Téléchargement | Le site qui propose le fichier | Une seconde demande, partielle (désactivable) |
| Ouverture du bilan | Google VersionHistory | Rien : lecture de la dernière version de Chrome |
| **À votre demande** | Have I Been Pwned | Les 5 premiers caractères de l'empreinte du mot de passe, sur 40 |
| **À votre demande** | VirusTotal | L'empreinte du fichier ou le nom du site |
| **À votre demande** | Le lien que vous faites « suivre » | Une visite sans cookies |

## Autorisations demandées

| Autorisation | Pourquoi |
|---|---|
| `declarativeNetRequest`, `webRequest`, `webNavigation` | Bloquer les requêtes, contrôler les adresses et leurs redirections, compter les blocages |
| `downloads` | Retenir et vérifier les téléchargements |
| `scripting` | Analyser les pages (fausses connexions, presse-papiers, liens) et anti-empreinte |
| `cookies`, `privacy` | Gérer les cookies et les réglages de confidentialité de Chrome |
| `storage`, `unlimitedStorage`, `alarms` | Garder les réglages et les listes, les mettre à jour |
| `notifications`, `contextMenus` | Vous prévenir ; clic droit « Analyser ce lien » et « Cette commande est-elle dangereuse ? » |
| `<all_urls>` | Protéger tous les sites |
| `management` *(facultative)* | Examiner vos autres extensions, seulement si vous cliquez sur « Examiner mes extensions » |
| `contentSettings` *(facultative)* | Refuser caméra, micro et notifications aux sites douteux, seulement si vous activez l'option |

## Limites

- Aucune protection n'est complète. Une page très bien faite, sur un site ancien piraté, peut passer. Gardez un antivirus, la double authentification et un gestionnaire de mots de passe.
- Une extension ne voit pas les autres programmes de l'ordinateur ni les autres navigateurs.
- L'âge d'un site est parfois inconnu : certains registres ne le publient pas.
- Quand une autre extension enregistre un fichier en lui choisissant un nom, Chrome oublie ce nom et reprend celui du site (constaté sur Chrome 158, dès qu'une extension contrôle les téléchargements).
- L'anti-empreinte peut gêner un site de dessin ou de retouche photo : ajoutez une exception pour lui.
- Testée sur Chrome 158. Les versions plus anciennes, à partir de la 120, n'ont pas été testées.

## Structure du projet

```text
V1.4.0/sentinel-vertex/
├── manifest.json      Déclaration de l'extension (Manifest V3)
├── background.js      Point d'entrée du service worker : relie les événements de Chrome aux modules
├── state.js           Statistiques, suivi par onglet, notifications
├── rules.js           Règles réseau (declarativeNetRequest), par groupes indépendants
├── lists.js           Téléchargement et consultation des listes
├── feeds.js           Lecture et index des listes de menaces
├── nav.js             Contrôle des adresses et des redirections, alertes, confiance temporaire
├── analysis.js        Analyse d'une adresse : lettres imitées, marques, sous-domaines
├── psl.js, brands.js  Suffixes officiels ; marques, sites officiels et logiciels connus
├── rdap.js            Âge d'un domaine, demandé au registre officiel
├── page.js            Jugement d'une page : fausse connexion, arnaque, en-têtes de sécurité
├── guard.js           Gardien de page, isolé des scripts du site
├── detect.js          Reconnaissance des commandes piégées
├── clip.js            Capteurs du presse-papiers, posés avant les scripts du site
├── downloads.js       Retenue et contrôle des téléchargements
├── files.js, zip.js   Vrai type d'un fichier, contenu d'une archive
├── fp.js              Anti-empreinte
├── tools.js, audit.js Outils, bilan de sécurité
├── score.js, text.js  Score d'un site, typographie
├── lib.js             Réglages, import et export, fonctions communes
├── popup.*  dashboard.*  confirm.*  blocked.*  style.css  icons.js
└── lists/  brand/  icons/  fonts/
```

Aucune dépendance, aucune compilation : le code chargé par Chrome est celui que vous lisez.

> Pour publier sur le Chrome Web Store, retirez la ligne `"key"` de `manifest.json` : elle sert à garder le même identifiant en installation manuelle.

## Sources et licences

| Ressource | Usage | Licence |
|---|---|---|
| [HaGeZi DNS Blocklists](https://github.com/hagezi/dns-blocklists) | Pubs, traqueurs, menaces, arnaques (téléchargées) | GPL-3.0 |
| [OpenPhish](https://openphish.com) | Hameçonnage confirmé (téléchargé) | Usage non commercial |
| [Red Flag Domains](https://red.flag.domains) | Domaines `.fr` suspects (téléchargés) | CC BY-NC-SA 4.0 |
| [PhishTank](https://phishtank.org) | Hameçonnage, désactivé par défaut | Conditions du service |
| [Public Suffix List](https://publicsuffix.org) | Limites des noms de domaine (incluse) | MPL 2.0 |
| [Chrome UX Report](https://developer.chrome.com/docs/crux) | Sites fréquentés, pour éviter les fausses alertes (inclus) | CC BY 4.0 |
| Space Grotesk | Police de l'interface (incluse) | SIL OFL 1.1 |
