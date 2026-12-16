# Sentinel Vertex 1.3.0

## Interface (charte conservée : couleurs et logo identiques)
- Pop-up agrandi (340 -> 420 px), score de sécurité du site (anneau 0-100), bascules en tuiles, pause rapide.
- Tableau de bord refondu : navigation à icônes, bandeau d'état, graphique d'activité sur 7 jours, pleine largeur (1240 px), adapté aux fenêtres étroites.
- Fenêtre de confirmation de téléchargement compacte (tout visible sans défiler), ouverte en haut à gauche de l'écran.
- Pages d'alerte redessinées ; plus aucune boîte de dialogue native (modales intégrées).

## Nouvelles fonctionnalités
- Pause temporaire (15 min, 1 h, 24 h) avec reprise automatique ; raccourci Alt+Maj+S.
- Liens propres : retire utm_*, fbclid, gclid, msclkid... avant la requête (compteur dans les statistiques).
- Anti-empreinte numérique (optionnel) : bruit invisible sur canvas/audio, GPU WebGL masqué, cœurs/mémoire arrondis.
- Mode HTTPS « passage automatique » (en plus du blocage avec page d'avertissement).
- Menu clic droit « Analyser ce lien avec Sentinel Vertex ».
- Sauvegarde / restauration des réglages (import validé), réinitialisation.
- Listes recommandées en un clic (StevenBlack, Peter Lowe, URLhaus, HaGeZi) ; liste intégrée étendue (cryptominers, traqueurs).
- Statistiques par jour (30 jours conservés).

## Corrections
- Réglages écrasés quand deux écritures se croisaient (mise à jour d'une liste pendant un changement de réglage) : écritures désormais sérialisées.
- Les WebSockets en clair (ws://) contournaient le mode HTTPS strict.
- Fenêtre de confirmation de 800 px de haut : débordait des petits écrans.
- Page d'alerte parfois vide (course avec le service worker) : relecture automatique.
- « Conserver » un domaine de cookies : l'affichage ne tenait pas compte des sous-domaines contrairement au nettoyage.
- Analyse d'un téléchargement dont le nom n'est pas encore connu : le nom officiel est lu dans l'en-tête Content-Disposition (un faux .pdf exécutable est détecté).
- Mode dégradé : une règle refusée par Chrome ne peut plus désactiver tout le reste.
