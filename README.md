SYSDASH – Tableau de bord système
1. Présentation du projet :
2. Sysdash est un outil d'administration, de surveillance et d'audit système développé en Bash pour les environnements Linux.

Il permet de centraliser plusieurs fonctionnalités essentielles à l'administration d'un système à travers une interface interactive accessible depuis le terminal.

Le projet repose sur l'exploitation des fichiers système présents dans /proc, des journaux d'événements stockés dans /var/log ainsi que des commandes natives Linux permettant d'analyser les utilisateurs, les processus et les permissions des fichiers.

L'objectif principal est de faciliter la surveillance du système, l'analyse des événements et la détection de configurations de sécurité potentiellement faibles.

2. Objectifs du projet
Les principaux objectifs de Sysdash sont :

Surveiller les ressources et l'état général du système Linux.
Consulter les informations relatives à la mémoire et à la charge système.
Analyser les journaux système et web.
Identifier les adresses IP les plus fréquentes dans les logs.
Détecter les erreurs HTTP 404.
Repérer les tentatives d'authentification échouées.
Auditer les utilisateurs et les permissions du système.
Identifier les fichiers possédant les bits SUID et SGID.
Détecter les fichiers et répertoires accessibles en écriture par tous.
Mettre en pratique les notions de programmation Bash et d'administration Linux.

3. Architecture du projet
Le projet est organisé de manière modulaire afin de séparer les différentes fonctionnalités et de faciliter la maintenance du code.

sysdash/

 sysdash.sh : Script principal et menu interactif
 log.sh : Module d'analyse des journaux système
 module_audit.sh : Module d'audit de sécurité et permissions
 README.md : Documentation du projet
 report.pdf : Rapport du projet (2 à 4 pages)
 demo.mp4 : Vidéo de démonstration du projet

Description des fichiers :

sysdash.sh	Script principal qui gère le menu interactif, le moniteur système, l'aide et les interruptions.

logs.sh	Module chargé de l'analyse des journaux système et web : adresses IP, erreurs HTTP 404 et échecs d'authentification.

module_audit.sh	Module consacré à l'audit des utilisateurs, de l'umask et des permissions SUID, SGID et World-Writable.

README.md	Documentation générale présentant le projet, ses fonctionnalités et les instructions d'installation et d'exécution.

report.pdf	Rapport technique de 2 à 4 pages présentant l'approche adoptée, les difficultés rencontrées, les résultats obtenus et le lien entre le projet et les notions étudiées en cours.

demo.mp4	Vidéo de démonstration présentant le fonctionnement de Sysdash, les différents modules et une explication du code source.

Cette organisation permet de développer et de modifier chaque module indépendamment.

4. Fonctionnalités principales :

4.1. Moniteur système – Jalon 2
Le premier module permet de surveiller les principales ressources du système Linux en exploitant les informations disponibles dans le répertoire virtuel /proc.

A. Surveillance de la charge système

Lecture du fichier /proc/loadavg afin d'afficher :

La charge moyenne sur 1 minute.
La charge moyenne sur 5 minutes.
La charge moyenne sur 15 minutes.
B. Surveillance de la mémoire RAM

Lecture du fichier /proc/meminfo pour obtenir :

La mémoire RAM totale.
La mémoire RAM utilisée.
La mémoire RAM disponible.
Les valeurs sont converties en mégaoctets (Mo) pour faciliter leur lecture.

C. Aperçu des processus

Exploration du répertoire /proc afin d'afficher les cinq premiers processus détectés, avec :

Leur identifiant PID.
Leur nom.
4.2. Analyse des logs – Jalon 3
Le deuxième module permet d'analyser les journaux système et web afin d'identifier certaines activités importantes.

Il comprend trois fonctionnalités principales.

A. Extraction du Top 10 des adresses IPv4

La fonction get_top_ips() :

Recherche les adresses IPv4 dans un fichier journal.
Vérifie que les quatre octets sont compris entre 0 et 255.
Compte les occurrences de chaque adresse.
Trie les résultats par fréquence décroissante.
Affiche les dix adresses les plus fréquentes.

B. Comptage des erreurs HTTP 404

La fonction count_http_404() analyse les journaux d'accès web et compte les requêtes ayant retourné le code HTTP 404.

C. Détection des échecs d'authentification

La fonction count_auth_failures() recherche plusieurs motifs associés aux tentatives de connexion échouées, notamment :

Failed password
Authentication failure
Invalid user
Failed login
Certains messages d'échec PAM.

Fichiers journaux recherchés :

/var/log/auth.log :	Authentifications (Debian/Ubuntu)

/var/log/secure	: Authentifications (certaines distributions Fedora/RHEL)

/var/log/syslog	: Événements système

/var/log/nginx/access.log	: Accès au serveur Nginx

/var/log/apache2/access.log	: Accès au serveur Apache (Debian/Ubuntu)

/var/log/httpd/access_log	: Accès au serveur Apache (Fedora/RHEL)

Le programme recherche automatiquement un fichier disponible parmi les emplacements définis.

4.3. Audit de sécurité et des permissions – Jalon 4

Le troisième module réalise un audit de configuration portant sur les utilisateurs, les permissions et certains fichiers sensibles du système. Il est composé de quatre parties :

A. Analyse des utilisateurs – /etc/passwd

La fonction audit_passwd_users() permet de :

Identifier les comptes privilégiés ayant un UID égal à 0.
Afficher les utilisateurs humains possédant un UID compris entre 1000 et 65533.
Identifier les comptes disposant d'un shell interactif.
Afficher la liste complète des comptes avec leurs UID, GID et shells.

B. Analyse de l'umask et des permissions octales

La fonction audit_umask_logic() permet de :

Récupérer l'umask courant du processus.
Calculer les permissions par défaut des fichiers.
Calculer les permissions par défaut des répertoires.
Présenter les droits en notation octale.
Signaler les configurations pouvant autoriser l'écriture au groupe ou aux autres utilisateurs.

La notation octale :
Permission	     Valeur
Lecture (r)	       4
Écriture (w)	       2
Exécution (x)	       1

C. Recherche des fichiers SUID et SGID

La fonction audit_suid_sgid() recherche les fichiers possédant des permissions particulières.

SUID : bit spécial correspondant à 4000.
SGID : bit spécial correspondant à 2000.

Les répertoires analysés sont :

/usr/bin
/usr/sbin
/bin
/sbin

Pour chaque fichier détecté, le programme affiche :

Son chemin.
Ses permissions octales.
Ses permissions symboliques.
Son propriétaire.
Son groupe.
Le type de bit spécial détecté.
L'affichage est limité à 25 résultats.

D. Détection des permissions faibles (World-Writable)

La fonction audit_weak_permissions() recherche les fichiers et répertoires accessibles en écriture par tous les utilisateurs.

Les répertoires analysés sont :

/etc
/var/tmp
/tmp
Le programme vérifie notamment la présence du Sticky Bit sur les répertoires partagés.

L'affichage est limité à 20 résultats.

4.4. Gestion des interruptions – Jalon 5
Sysdash utilise la commande Bash trap pour gérer les interruptions du programme.

Les signaux pris en charge sont :

SIGINT : interruption généralement provoquée par Ctrl+C.
SIGTERM : demande de terminaison du processus.
Lorsqu'une interruption est détectée, le programme affiche un message de fermeture et termine proprement son exécution.

4.5. Système d'aide
Le programme intègre une option d'aide permettant de consulter les commandes disponibles et les modules proposés.

Commande :
./sysdash.sh --help

5. Technologies et commandes utilisées
Le projet utilise les technologies et commandes suivantes :

Technologie/Commande	       Rôle
Bash	                     Langage principal
/proc	                     Collecte des informations système
/var/log	                 Accès aux journaux
awk	                       Traitement et extraction de données
grep	                     Recherche de motifs
sort	                     Tri des résultats
uniq	                     Comptage des occurrences
find	                     Recherche de fichiers
stat	                     Consultation des permissions
printf	                   Formatage des résultats
umask	                     Gestion des permissions par défaut
source	                   Chargement des modules Bash
trap	                     Gestion des interruptions
read	                     Lecture des choix utilisateur

6. Prérequis
Pour utiliser Sysdash, les conditions suivantes doivent être réunies :

- Un système d'exploitation Linux.
- Bash installé.
- Un terminal permettant l'exécution des scripts.
- Les utilitaires standards Linux : awk, grep, sort, uniq, find, stat, head, printf, basename et sleep.
Le projet est compatible avec les distributions Linux courantes, notamment :
- Ubuntu
- Debian
- Linux Mint
- Kali Linux
- Fedora
- Autres distributions disposant de Bash et des utilitaires GNU.

 INSTRUCTIONS D'EXECUTION :

ETAPE 1 : Ouvrir un terminal :
Ouvrir un terminal Linux et se placer dans le répertoire contenant le projet.
ETAPE 2 : Vérifier les fichiers :
ls -l
CE qui vérifie que les trois scripts Bash sont présents :
sysdash.sh
log.sh
module_audit.sh
ETAPE 3 : Autoriser l'exécution du script principal
Exécuter la commande suivante :
chmod +x sysdash.sh
Les deux autres fichiers sont chargés par le script principal et doivent simplement être accessibles en lecture.
ETAPE 4 : Vérifier la syntaxe des scripts
Avant le lancement, vérifier les trois scripts avec les commandes suivantes :
bash -n sysdash.sh
bash -n log.sh
bash -n module_audit.sh
Si aucune erreur ne s'affiche, aucune erreur de syntaxe Bash n'a été détectée.

Procédure d'éxécution :

Étape 1 : Lancer le programme
Depuis le répertoire, exécuter :
./sysdash.sh
ou utiliser : bash sysdash.sh



7. Exécution du programme
Après le lancement, le menu interactif suivant apparaît :
========================================
       SYSDASH - Tableau de bord
========================================
1. Moniteur système
2. Analyse de logs
3. Audit permissions
4. Quitter
========================================
Choisissez une option [1-4] :
L'utilisateur peut sélectionner le module souhaité en saisissant son numéro.
ETAPE 3 : Tester les différents modules

Option 1 – Moniteur système
Saisir : 1
Le programme affiche :
La charge moyenne du système sur 1, 5 et 15 minutes.
La mémoire RAM totale, utilisée et disponible.
Les cinq premiers processus détectés avec leur PID et leur nom.
Appuyer sur Entrée pour revenir au menu principal.

Option 2 – Analyse des logs
Saisir : 2
Le programme effectue les opérations suivantes :
Extraction du Top 10 des adresses IPv4.
Comptage des erreurs HTTP 404.
Comptage des tentatives d'authentification échouées.
Les journaux sont recherchés automatiquement parmi les chemins configurés dans le script.
Appuyer sur Entrée pour revenir au menu principal.

Option 3 – Audit de sécurité et permissions
Saisir : 3
Le programme réalise quatre analyses :

Analyse des comptes utilisateurs dans /etc/passwd.
Analyse de l'umask et calcul des permissions octales.
Recherche des fichiers SUID et SGID.
Détection des fichiers et répertoires World-Writable.
Appuyer sur Entrée pour revenir au menu principal.

Option 4 – Quitter

Saisir : 4
Le programme affiche un message de fermeture et termine son exécution.

Affichage de l'aide :

Pour consulter les options disponibles sans lancer le menu interactif :
./sysdash.sh --help
Cette commande affiche une présentation du programme et de ses différentes fonctionnalités.

8. Gestion des interruptions
Le programme prend en charge les interruptions grâce à la commande Bash trap.

Pour interrompre l'exécution à tout moment, utiliser :
Ctrl + C
Un message de fermeture est alors affiché.

Remarques importantes :

Les fichiers sysdash.sh, log.sh et module_audit.sh doivent rester dans le même répertoire.
Les noms utilisés dans les commandes source doivent correspondre exactement aux noms des fichiers.
Certains journaux peuvent être absents selon la distribution Linux ou les services installés.
Pour obtenir des résultats plus complets, l'utilisation de sudo peut être nécessaire.
Il est recommandé de vérifier la syntaxe des scripts avant chaque exécution.

9. Description du menu

Option	           Fonctionnalité
1	           Lance le moniteur système
2	           Lance l'analyse des logs
3	           Lance l'audit de sécurité et des permissions
4	           Ferme le programme

Afin de quitter le programme, on a deux possibilités :

Sélectionner l'option 4. Quitter.
Utiliser Ctrl+C pour interrompre l'exécution.
Le programme affiche un message de fermeture

9. Apports pédagogiques
La réalisation de Sysdash permet de mettre en pratique plusieurs compétences en administration système et en programmation Bash :

Création et structuration de scripts Bash.
Utilisation des variables, fonctions et paramètres.
Manipulation des conditions et des boucles.
Gestion des fichiers et répertoires Linux.
Exploitation de /proc et /var/log.
Traitement de données avec les commandes Unix.
Gestion des utilisateurs et des groupes.
Compréhension des permissions octales.
Étude des bits SUID, SGID et Sticky Bit.
Gestion des signaux avec trap.
Organisation d'une application en modules indépendants.

10. Conclusion
Sysdash est un tableau de bord d'administration système en Bash qui regroupe trois fonctionnalités principales : la surveillance des ressources Linux, l'analyse des journaux et l'audit des permissions.
Son architecture modulaire facilite son évolution, sa maintenance et l'ajout de nouvelles fonctionnalités.
Ce projet constitue une application pratique en scripting Bash, en administration Linux et en sécurité informatique.

