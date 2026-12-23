# Sentinel Vertex 1.4.0

Relecture complète du code, nouvelles protections, corrections de failles. Charte graphique inchangée (couleurs et logo).

> **Mise à jour depuis la 1.3 :** exportez vos réglages, supprimez l'ancienne version, chargez la 1.4, puis importez vos réglages. La 1.4 a un identifiant fixe : Chrome la voit comme une nouvelle extension. C'est la dernière fois, les versions suivantes garderont vos réglages.

## Nouvelles protections

- **Fausses pages de connexion.** Dès qu'une page demande un mot de passe, un code, une carte ou une phrase secrète, l'extension compare ce qu'elle prétend être (titre, logos, liens) à ce qu'elle est (adresse, âge, hébergeur). Une page piégée est repérée même si aucune liste ne la connaît, y compris une pièce jointe HTML ouverte depuis le disque. Ce que vous tapez n'est jamais lu.
- **Pages qui se cachent.** Champ « mot de passe » déguisé en texte, formulaire rangé dans un « shadow DOM » fermé, page réécrite après son chargement, copie glissée dans un dossier interne d'un site piraté ou dans une page Google Sites, mot de passe envoyé à un service de formulaires : ces détours sont reconnus.
- **Commandes piégées (ClickFix, faux CAPTCHA).** La copie d'une commande dangereuse est arrêtée avant d'atteindre le presse-papiers, quelle que soit la méthode utilisée par la page. Un site connu qui affiche soudain un faux CAPTCHA est arrêté aussi : il a probablement été piraté.
- **Adresse de paiement remplacée pendant la copie** (IBAN, cryptomonnaies) : l'adresse d'origine est rétablie.
- **Liens trompeurs.** Un lien qui affiche `impots.gouv.fr` mais ouvre un autre site est arrêté au clic, y compris dans une messagerie web.
- **Arnaques.** Faux support technique, fausse mise à jour de Chrome, fausse vérification « Cliquez sur Autoriser ».
- **Programmes lancés par un site.** `search-ms:`, `ms-msdt:` et similaires sont bloqués ; AnyDesk, TeamViewer ou Office demandent votre accord sur un site inconnu.
- **Vol de données.** L'envoi vers un robot Telegram ou un salon Discord, méthode courante des kits d'hameçonnage, est coupé.
- **Réseau local.** Un site ne peut plus sonder votre box, vos appareils ou un programme de votre PC.
- **Fichiers.** Contenu des archives ZIP lu à distance sans les télécharger, macros cachées, PDF et raccourcis piégés, faux installeurs, page web fabriquant un fichier caché, réputation du site d'origine.

## Nouveaux outils

- Trois niveaux de protection en un clic : Équilibré, Renforcé, Maximal.
- Bilan de sécurité noté sur 100, avec correction en un clic. Il vérifie aussi que Chrome est à jour.
- Examen des autres extensions installées (autorisation demandée seulement si vous l'utilisez).
- Rubrique Outils : vérifier un lien (y compris raccourci), une commande, un fichier, un mot de passe ; générer un mot de passe.
- Sérieux technique d'un site noté de A à F dans la fenêtre de l'extension.
- Empreinte SHA-256 et fiche VirusTotal depuis la fenêtre de téléchargement.

## Failles et bugs corrigés

- Un site pouvait détecter l'extension en demandant l'un de ses fichiers. Ce n'est plus possible.
- La cible d'une redirection n'était pas contrôlée avant d'être ouverte.
- La liste des sites « connus », jamais contrôlés, datait de 2014 : 30 de ces domaines sont aujourd'hui signalés comme malveillants. Elle est remplacée par des données de novembre 2026.
- Écrire « co.uk » dans les sites de confiance désactivait la protection sur tous les sites en `.co.uk`. Une extension entière est maintenant refusée partout.
- Une liste distante piratée ou mal formée pouvait bloquer votre banque ou des milliers de sites d'un coup.
- Accepter un téléchargement laissait passer sans contrôle les suivants à la même adresse. L'accord vaut maintenant pour un seul fichier.
- En mode « passage automatique », un site sans HTTPS affichait une erreur de Chrome sans issue. Une page explique la situation et laisse choisir.
- En navigation privée, le nom des sites n'est plus écrit sur le disque.
- Une page pouvait retenir l'utilisateur avec « Voulez-vous vraiment quitter ? » au moment d'une alerte.
- Le fichier d'export des réglages était enregistré sous un nom illisible.
- Un clic sur un lien de téléchargement effaçait les compteurs de la page affichée.
- Deux listes de la 1.3 avaient disparu ou exigeaient désormais une clé : elles sont remplacées automatiquement.
- Anti-empreinte réécrit : l'ancienne version était détectable par les sites.

## Confort

- Fenêtre de téléchargement : toujours en haut à gauche, elle prend exactement la taille du contenu. Le code et les boutons restent visibles même sur un très petit écran.
- Exceptions par site appliquées en moins d'une seconde.
- Mise à jour quotidienne des listes, avec serveur de secours et nouveaux essais en cas de panne.

## Vérifications

Testée dans Chrome 158 (Linux) face à un faux Internet local : navigation, pages piégées, presse-papiers, téléchargements, interface, redémarrages, migration, navigation privée. L'analyse d'adresses a été mesurée sur 1,68 million de sites réels : 113 alertes, soit 0,007 %.

Vitesse, sur une machine à 2 cœurs : environ 15 ms de plus pour une page simple, 60 à 80 ms pour une page très lourde (1 500 liens, 10 cadres, 60 images).

Non testé : versions de Chrome antérieures à la 158, Windows et macOS.
