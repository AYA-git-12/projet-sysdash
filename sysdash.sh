
#!/usr/bin/env bash
# ==============================================================================
# Projet : SYSDASH - Tableau de bord d'administration système
# Script principal : menu, aide, moniteur système et gestion des interruptions
# ==============================================================================

# Répertoire du projet (permet de lancer le script depuis n'importe où)
SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"

# Chargement des modules
if [[ ! -r "$SCRIPT_DIR/logs.sh" ]]; then
    echo "[!] Erreur : fichier logs.sh introuvable ou illisible."
    exit 1
fi

if [[ ! -r "$SCRIPT_DIR/audit.sh" ]]; then
    echo "[!] Erreur : fichier audit.sh introuvable ou illisible."
    exit 1
fi

source "$SCRIPT_DIR/logs.sh"
source "$SCRIPT_DIR/audit.sh"

# ------------------------------------------------------------------------------
# Gestion propre des interruptions
# ------------------------------------------------------------------------------

nettoyage_sortie() {
    trap - INT TERM
    echo -e "\n\n[!] Interruption détectée. Fermeture propre de Sysdash..."
    exit 0
}

trap nettoyage_sortie INT TERM

# ------------------------------------------------------------------------------
# Fonction d'affichage de l'aide
# ------------------------------------------------------------------------------

afficher_aide() {
    cat << EOF
Usage: ./sysdash.sh [OPTION]

SYSDASH - Tableau de bord d'administration système en Bash.

Options :
  -h, --help      Affiche ce message d'aide et quitte le script.

Modules disponibles :
  1. Moniteur système (/proc)
  2. Analyse des logs (/var/log)
  3. Audit de sécurité et permissions
  4. Quitter

Exécution :
  ./sysdash.sh
  ./sysdash.sh --help
EOF
}

# ------------------------------------------------------------------------------
# JALON 2 : Moniteur système
# ------------------------------------------------------------------------------

module_moniteur() {
    [[ -t 1 ]] && clear

    echo "========================================"
    echo "       MONITEUR SYSTÈME EN DIRECT       "
    echo "========================================"

    # 1. Charge système
    echo "[+] Charge système (Load Average) :"

    if [[ -r /proc/loadavg ]]; then
        read -r l1 l5 l15 rest < /proc/loadavg

        echo "    - 1 minute   : $l1"
        echo "    - 5 minutes  : $l5"
        echo "    - 15 minutes : $l15"
    else
        echo "    [!] Impossible de lire /proc/loadavg."
    fi

    echo ""

    # 2. Mémoire RAM
    echo "[+] Utilisation de la mémoire :"

    if [[ -r /proc/meminfo ]]; then
        mem_total=$(awk '/^MemTotal:/ {print $2}' /proc/meminfo)
        mem_avail=$(awk '/^MemAvailable:/ {print $2}' /proc/meminfo)

        if [[ -n "$mem_total" && -n "$mem_avail" ]]; then
            mem_total_mb=$((mem_total / 1024))
            mem_avail_mb=$((mem_avail / 1024))
            mem_used_mb=$((mem_total_mb - mem_avail_mb))

            echo "    - RAM totale     : ${mem_total_mb} Mo"
            echo "    - RAM utilisée   : ${mem_used_mb} Mo"
            echo "    - RAM disponible : ${mem_avail_mb} Mo"
        else
            echo "    [!] Informations mémoire indisponibles."
        fi
    else
        echo "    [!] Impossible de lire /proc/meminfo."
    fi

    echo ""

    # 3. Aperçu des processus
    echo "[+] Top 5 des processus en cours (par PID) :"

    printf "    %-8s %-20s\n" "PID" "Nom du processus"
    printf "    %-8s %-20s\n" "---" "----------------"

    count=0

    for pid_dir in /proc/[0-9]*; do
        [[ -d "$pid_dir" ]] || continue

        pid="${pid_dir##*/}"

        if [[ -r "$pid_dir/comm" ]]; then
            IFS= read -r nom < "$pid_dir/comm"

            printf "    %-8s %-20s\n" "$pid" "$nom"

            ((count++))

            [[ $count -ge 5 ]] && break
        fi
    done

    echo "========================================"

    read -r -p "Appuyez sur Entrée pour revenir au menu principal..." || true
}

# ------------------------------------------------------------------------------
# Vérification des arguments
# ------------------------------------------------------------------------------

if [[ $# -gt 0 ]]; then
    if [[ $# -eq 1 && ( "$1" == "-h" || "$1" == "--help" ) ]]; then
        afficher_aide
        exit 0
    else
        echo "Erreur : option inconnue ou arguments invalides." >&2
        echo "Utilisez './sysdash.sh --help' pour voir l'aide." >&2
        exit 1
    fi
fi

# ------------------------------------------------------------------------------
# Menu principal
# ------------------------------------------------------------------------------

while true; do

    [[ -t 1 ]] && clear

    echo "========================================"
    echo "       SYSDASH - Tableau de bord        "
    echo "========================================"
    echo "1. Moniteur système"
    echo "2. Analyse de logs"
    echo "3. Audit permissions"
    echo "4. Quitter"
    echo "========================================"

    if ! read -r -p "Choisissez une option [1-4] : " choix; then
        echo -e "\nFin de l'entrée. Fermeture de Sysdash."
        exit 0
    fi

    case "$choix" in

        1)
            module_moniteur
            ;;

        2)
            module_logs
            ;;

        3)
            module_audit
            ;;

        4)
            echo "Au revoir ! Fermeture de Sysdash."
            exit 0
            ;;

        *)
            echo ""
            echo "[!] Erreur : choix invalide."
            echo "Veuillez entrer un chiffre entre 1 et 4."
            sleep 1.5
            ;;
    esac

done

