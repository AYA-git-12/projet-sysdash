
#!/usr/bin/env bash
# ==============================================================================
# JALON 4 : Audit de sécurité et des permissions
# ==============================================================================

# ------------------------------------------------------------------------------
# 1. Analyse des utilisateurs (/etc/passwd)
# ------------------------------------------------------------------------------

audit_passwd_users() {

    local passwd_file="/etc/passwd"

    if [[ ! -r "$passwd_file" ]]; then
        echo "[!] Impossible de lire $passwd_file."
        return 1
    fi

    echo "--- [1/4] Analyse des utilisateurs et shells ---"

    echo ""
    echo "[+] Comptes privilégiés (UID = 0) :"

    awk -F: '
    $3 == 0 {
        printf "    - %-15s UID=%-5s GID=%-5s Shell=%s\n",
        $1, $3, $4, $7
    }' "$passwd_file"

    echo ""
    echo "[+] Utilisateurs humains avec shell interactif :"

    awk -F: '
    $3 >= 1000 && $3 < 65534 &&
    $7 !~ /(nologin|false)$/ {
        printf "    - %-15s UID=%-5s GID=%-5s Shell=%s\n",
        $1, $3, $4, $7
    }' "$passwd_file"

    echo ""
    echo "[+] Liste complète des comptes :"

    awk -F: '
    {
        printf "    %-18s | UID: %-5s | GID: %-5s | %s\n",
        $1, $3, $4, $7
    }' "$passwd_file"
}

# ------------------------------------------------------------------------------
# 2. Analyse de l'umask et calcul des permissions octales
# ------------------------------------------------------------------------------

audit_umask_logic() {

    echo ""
    echo "--- [2/4] Analyse de l'umask et des permissions ---"

    local raw_umask
    local padded_umask

    raw_umask=$(umask)

    # Conversion correcte du masque en notation octale sur 4 chiffres
    printf -v padded_umask '%04o' "$((8#$raw_umask))"

    local u_mask="${padded_umask:1:1}"
    local g_mask="${padded_umask:2:1}"
    local o_mask="${padded_umask:3:1}"

    # Calcul des permissions des répertoires (base 777)
    local dir_u=$((7 - u_mask))
    local dir_g=$((7 - g_mask))
    local dir_o=$((7 - o_mask))

    # Calcul des permissions des fichiers (base 666)
    local file_u=$((6 - u_mask))
    local file_g=$((6 - g_mask))
    local file_o=$((6 - o_mask))

    echo "    - Umask courant        : $padded_umask"
    echo "    - Permissions dossiers : ${dir_u}${dir_g}${dir_o}"
    echo "    - Permissions fichiers : ${file_u}${file_g}${file_o}"

    echo ""
    echo "    Rappel des permissions octales :"
    echo "    r = 4 (lecture)"
    echo "    w = 2 (écriture)"
    echo "    x = 1 (exécution)"

    echo ""

    # Vérification de la restriction d'écriture pour others
    if (( o_mask & 2 )); then
        echo "    [OK] L'écriture est interdite aux autres par l'umask."
    else
        echo "    [!] ALERTE : les permissions par défaut peuvent autoriser"
        echo "        l'écriture aux autres utilisateurs."
    fi

    if (( g_mask & 2 )); then
        echo "    [OK] L'écriture est interdite au groupe par l'umask."
    else
        echo "    [!] Attention : l'écriture peut être autorisée au groupe."
    fi
}

# ------------------------------------------------------------------------------
# 3. Recherche des fichiers SUID et SGID
# ------------------------------------------------------------------------------

audit_suid_sgid() {

    echo ""
    echo "--- [3/4] Recherche des fichiers SUID et SGID ---"

    echo "Répertoires analysés : /usr/bin, /usr/sbin, /bin, /sbin"
    echo ""

    local count=0
    local bin_path
    local oct_perms
    local sym_perms
    local owner
    local group
    local bit_type

    while IFS= read -r -d '' bin_path; do

        oct_perms=$(stat -c "%a" "$bin_path" 2>/dev/null)
        sym_perms=$(stat -c "%A" "$bin_path" 2>/dev/null)
        owner=$(stat -c "%U" "$bin_path" 2>/dev/null)
        group=$(stat -c "%G" "$bin_path" 2>/dev/null)

        bit_type=""

        [[ -u "$bin_path" ]] && bit_type+="SUID "
        [[ -g "$bin_path" ]] && bit_type+="SGID "

        printf "    - %-35s | Octal: %-5s | %-11s | %s:%s | %s\n" \
            "$bin_path" "$oct_perms" "$sym_perms" \
            "$owner" "$group" "$bit_type"

        ((count++))

        # Limitation à 25 résultats
        if (( count >= 25 )); then
            break
        fi

    done < <(
        find /usr/bin /usr/sbin /bin /sbin \
            -type f \( -perm -4000 -o -perm -2000 \) \
            -print0 2>/dev/null
    )

    if (( count == 0 )); then
        echo "    Aucun fichier SUID/SGID détecté ou répertoires inaccessibles."
    fi
}

# ------------------------------------------------------------------------------
# 4. Détection des permissions faibles (World-Writable)
# ------------------------------------------------------------------------------

audit_weak_permissions() {

    echo ""
    echo "--- [4/4] Détection des permissions faibles ---"

    echo "Recherche dans /etc, /var/tmp et /tmp"
    echo ""

    local count=0
    local target
    local oct_perms
    local sym_perms
    local risk_note

    while IFS= read -r -d '' target; do

        oct_perms=$(stat -c "%a" "$target" 2>/dev/null)
        sym_perms=$(stat -c "%A" "$target" 2>/dev/null)

        if [[ -d "$target" && ! -k "$target" ]]; then
            risk_note="RISQUE : dossier sans Sticky Bit"
        elif [[ -d "$target" && -k "$target" ]]; then
            risk_note="Dossier partagé avec Sticky Bit"
        else
            risk_note="RISQUE : fichier modifiable par tous"
        fi

        printf "    - %-35s | Octal: %-5s | %-11s | %s\n" \
            "$target" "$oct_perms" "$sym_perms" "$risk_note"

        ((count++))

        # Limitation à 20 résultats
        if (( count >= 20 )); then
            break
        fi

    done < <(
        find /etc /var/tmp /tmp \
            -xdev \( -type f -o -type d \) \
            -perm -0002 \
            -print0 2>/dev/null
    )

    if (( count == 0 )); then
        echo "    Aucun fichier ou répertoire world-writable détecté."
    fi
}

# ------------------------------------------------------------------------------
# Fonction principale du module d'audit
# ------------------------------------------------------------------------------

module_audit() {

    [[ -t 1 ]] && clear

    echo "================================================================"
    echo "             AUDIT DE SÉCURITÉ ET DES PERMISSIONS"
    echo "================================================================"

    audit_passwd_users
    audit_umask_logic
    audit_suid_sgid
    audit_weak_permissions

    echo ""
    echo "================================================================"

    read -r -p "Appuyez sur Entrée pour revenir au menu principal..." || true
}
