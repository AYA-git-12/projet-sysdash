
#!/usr/bin/env bash
# ==============================================================================
# JALON 3 : Analyse des logs système et web
# ==============================================================================

# ------------------------------------------------------------------------------
# 1. Extraction du Top 10 des adresses IPv4
# ------------------------------------------------------------------------------

get_top_ips() {
    local log_file="${1:-/var/log/syslog}"

    if [[ ! -r "$log_file" ]]; then
        echo "[!] Fichier illisible ou introuvable : $log_file"
        return 1
    fi

    echo "Adresse IP       Occurrences"

    grep -oE '([0-9]{1,3}\.){3}[0-9]{1,3}' "$log_file" |
        awk -F. '
        NF == 4 &&
        $1 <= 255 && $2 <= 255 &&
        $3 <= 255 && $4 <= 255 {
            print
        }' |
        sort |
        uniq -c |
        sort -nr |
        head -n 10 |
        awk '{printf "%-16s %s\n", $2, $1}'

    return 0
}

# ------------------------------------------------------------------------------
# 2. Comptage des erreurs HTTP 404
# ------------------------------------------------------------------------------

count_http_404() {
    local log_file="${1:-/var/log/nginx/access.log}"

    if [[ ! -r "$log_file" ]]; then
        echo "[!] Fichier illisible ou introuvable : $log_file"
        return 1
    fi

    awk '
    $9 == 404 { count++ }
    END {
        printf "Nombre d erreurs HTTP 404 : %d\n", count + 0
    }' "$log_file"
}

# ------------------------------------------------------------------------------
# 3. Comptage des échecs d'authentification
# ------------------------------------------------------------------------------

count_auth_failures() {
    local log_file="${1:-/var/log/auth.log}"

    if [[ ! -r "$log_file" ]]; then
        echo "[!] Fichier illisible ou introuvable : $log_file"
        return 1
    fi

    awk '
    {
        line = tolower($0)

        if (
            line ~ /failed password/ ||
            line ~ /authentication failure/ ||
            line ~ /invalid user/ ||
            line ~ /failed login/ ||
            line ~ /pam_unix\(.*:auth\):.*failure/
        ) {
            count++
        }
    }

    END {
        printf "Nombre d échecs d authentification : %d\n", count + 0
    }' "$log_file"
}

# ------------------------------------------------------------------------------
# 4. Sélection des fichiers journaux disponibles
# ------------------------------------------------------------------------------

module_logs() {

    local auth_log=""
    local web_log=""

    # Recherche du journal d'authentification disponible
    for candidate in \
        /var/log/auth.log \
        /var/log/secure \
        /var/log/syslog
    do
        if [[ -r "$candidate" ]]; then
            auth_log="$candidate"
            break
        fi
    done

    # Recherche du journal web disponible
    for candidate in \
        /var/log/nginx/access.log \
        /var/log/apache2/access.log \
        /var/log/httpd/access_log
    do
        if [[ -r "$candidate" ]]; then
            web_log="$candidate"
            break
        fi
    done

    echo ""
    echo "=================================================="
    echo "              ANALYSE DES LOGS"
    echo "=================================================="

    # Analyse des adresses IP
    echo ""
    echo "[1] Top 10 des adresses IP"

    if [[ -n "$auth_log" ]]; then
        echo "Fichier analysé : $auth_log"
        get_top_ips "$auth_log"
    else
        echo "[!] Aucun journal système lisible trouvé."
    fi

    # Analyse des erreurs HTTP
    echo ""
    echo "[2] Erreurs HTTP 404"

    if [[ -n "$web_log" ]]; then
        echo "Fichier analysé : $web_log"
        count_http_404 "$web_log"
    else
        echo "[!] Aucun journal web lisible trouvé."
    fi

    # Analyse des authentifications
    echo ""
    echo "[3] Échecs d'authentification"

    if [[ -n "$auth_log" ]]; then
        echo "Fichier analysé : $auth_log"
        count_auth_failures "$auth_log"
    else
        echo "[!] Aucun journal d'authentification disponible."
    fi

    echo ""
    echo "=================================================="

    read -r -p "Appuyez sur Entrée pour revenir au menu principal..." || true
}
