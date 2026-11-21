#!/usr/bin/env bash

# Extrait le Top 10 des adresses IPv4 depuis un fichier de log
get_top_ips() {
    local log_file="${1:-/var/log/syslog}"

    if [[ ! -r "$log_file" ]]; then
        echo "Fichier illisible ou introuvable : $log_file"
        return 1
    fi

    grep -oE '([0-9]{1,3}\.){3}[0-9]{1,3}' "$log_file" \
        | sort \
        | uniq -c \
        | sort -nr \
        | head -n 10 \
        | awk '{printf "%-16s %s\n", $2, $1}'
}

# Compte le nombre d'erreurs HTTP 404 dans un fichier de log web
count_http_404() {
    local log_file="${1:-/var/log/nginx/access.log}"

    if [[ ! -r "$log_file" ]]; then
        echo "Fichier illisible ou introuvable : $log_file"
        return 1
    fi

    awk '$0 ~ /"[^"]+"[[:space:]]+404([[:space:]]|$)/ || $(NF-1) == 404 || $NF == 404 { c++ } END { print c + 0 }' "$log_file"
}

# Compte les tentatives d'authentification échouées
count_auth_failures() {
    local log_file="${1:-/var/log/auth.log}"

    if [[ ! -r "$log_file" ]]; then
        echo "Fichier illisible ou introuvable : $log_file"
        return 1
    fi

    grep -iE 'failed password|authentication failure|invalid user|pam_unix\(.*:auth\):.*failure|failed login' "$log_file" | wc -l
}

# Fonction principale du jalon Analyse de logs (/var/log)
module_logs() {
    local auth_log="${1:-/var/log/auth.log}"
    local web_log="${2:-/var/log/nginx/access.log}"

    if [[ ! -r "$auth_log" && -r "/var/log/syslog" ]]; then
        auth_log="/var/log/syslog"
    fi

    echo "=== Analyse de logs ==="
    echo "-- Top IP ($auth_log) --"
    get_top_ips "$auth_log"

    echo "-- Erreurs HTTP 404 ($web_log) --"
    count_http_404 "$web_log"

    echo "-- Echecs d'authentification ($auth_log) --"
    count_auth_failures "$auth_log"
}