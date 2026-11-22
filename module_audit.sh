# ==============================================================================
# JALON 4 : Audit de Sécurité et des Permissions 
# Couvre : /etc/passwd, UID/GID, notation octale, umask, SUID/SGID,
#          et détection de permissions faibles (world-writable).
# ==============================================================================

# 1. Analyse de /etc/passwd : comptes root, utilisateurs humains et shells
audit_passwd_users() {
    local passwd_file="/etc/passwd"

    if [[ ! -r "$passwd_file" ]]; then
        echo "[!] Erreur : impossible de lire $passwd_file." >&2
        return 1
    fi

    echo "--- [1/4] Analyse des utilisateurs et shells (/etc/passwd) ---"
    echo "[+] Comptes privilèges (UID == 0) :"
    awk -F: '$3 == 0 { printf "    - %-15s UID=%-4s GID=%-4s Shell=%s\n", $1, $3, $4, $7 }' "$passwd_file"

    echo ""
    echo "[+] Utilisateurs humains avec shell interactif (UID >= 1000, hors nologin/false) :"
    awk -F: '$3 >= 1000 && $3 < 65534 && $7 !~ /(nologin|false)$/ { printf "    - %-15s UID=%-4s GID=%-4s Shell=%s\n", $1, $3, $4, $7 }' "$passwd_file"

    echo ""
    echo "[+] Liste complète (Utilisateur : UID : GID : Shell) :"
    awk -F: '{ printf "    %-18s | UID: %-5s | GID: %-5s | %s\n", $1, $3, $4, $7 }' "$passwd_file"
}

# 2. Logique de l'umask et calcul octal des droits par défaut
audit_umask_logic() {
    echo ""
    echo "--- [2/4] Logique de l'umask et calcul octal ---"

    local raw_umask
    raw_umask=$(umask)

    # Normalisation sur 4 chiffres octaux (ex: "22" -> "0022")
    local padded_umask
    padded_umask=$(printf "%04s" "$raw_umask")

    # Extraction des 3 derniers chiffres octaux (propriétaire, groupe, autres)
    local u_mask="${padded_umask:1:1}"
    local g_mask="${padded_umask:2:1}"
    local o_mask="${padded_umask:3:1}"

    # Base maximale : 777 pour les répertoires, 666 pour les fichiers réguliers
    local dir_u=$(( 7 - u_mask ))
    local dir_g=$(( 7 - g_mask ))
    local dir_o=$(( 7 - o_mask ))

    local file_u=$(( 6 - u_mask ))
    local file_g=$(( 6 - g_mask ))
    local file_o=$(( 6 - o_mask ))

    # Protection anti-négatif (au cas où un chiffre du masque > 6 ou > 7)
    (( dir_u < 0 )) && dir_u=0
    (( dir_g < 0 )) && dir_g=0
    (( dir_o < 0 )) && dir_o=0
    (( file_u < 0 )) && file_u=0
    (( file_g < 0 )) && file_g=0
    (( file_o < 0 )) && file_o=0

    echo "    - umask courant        : $padded_umask (brut : $raw_umask)"
    echo "    - Droits dossier (777) : ${dir_u}${dir_g}${dir_o} (calcul : 777 - ${u_mask}${g_mask}${o_mask})"
    echo "    - Droits fichier (666) : ${file_u}${file_g}${file_o} (calcul : 666 - ${u_mask}${g_mask}${o_mask})"
    echo "    - Rappel octal         : r=4, w=2, x=1 (ex. rwx = 4+2+1 = 7, r-x = 4+0+1 = 5)"

    if [[ "$g_mask" -gt 2 || "$o_mask" -gt 2 ]]; then
        echo "    [!] Attention : umask restrictif détecté."
    elif [[ "$o_mask" -eq 0 ]]; then
        echo "    [!] Alerte sécurité : 'autres' (others) n'ont aucune restriction d'écriture (o_mask=0)."
    else
        echo "    [OK] Configuration umask standard/saine."
    fi
}

# 3. Recherche des binaires avec bits SUID (4000) ou SGID (2000)
audit_suid_sgid() {
    echo ""
    echo "--- [3/4] Recherche des binaires SUID (4000) et SGID (2000) ---"
    echo "    (Scan ciblé sur /usr/bin, /usr/sbin, /bin, /sbin pour rapidité)"

    # -perm -4000 vérifie que le bit SUID est actif ; -perm -2000 vérifie SGID
    find /usr/bin /usr/sbin /bin /sbin -type f \( -perm -4000 -o -perm -2000 \) 2>/dev/null \
        | sort \
        | while IFS= read -r bin_path; do
            local oct_perms sym_perms owner group bit_type
            oct_perms=$(stat -c "%a" "$bin_path" 2>/dev/null)
            sym_perms=$(stat -c "%A" "$bin_path" 2>/dev/null)
            owner=$(stat -c "%U" "$bin_path" 2>/dev/null)
            group=$(stat -c "%G" "$bin_path" 2>/dev/null)

            bit_type=""
            [[ -u "$bin_path" ]] && bit_type="${bit_type}SUID "
            [[ -g "$bin_path" ]] && bit_type="${bit_type}SGID "

            printf "    - %-38s | Octal: %-5s | %-10s | %s:%s | %s\n" \
                "$bin_path" "$oct_perms" "$sym_perms" "$owner" "$group" "$bit_type"
        done | head -n 25
}

# 4. Détection des fichiers / dossiers à permissions faibles (world-writable)
audit_weak_permissions() {
    echo ""
    echo "--- [4/4] Détection des permissions faibles (accessibles en écriture à tous) ---"
    echo "    (Recherche fichiers/dossiers 'world-writable' hors /proc, /sys, /dev)"

    # -perm -0002 signifie que le bit d'écriture pour 'others' est activé
    # On signale particulièrement les dossiers sans sticky bit (+1000 / t) comme /tmp
    find /etc /var/tmp /tmp -xdev \( -type f -o -type d \) -perm -0002 2>/dev/null \
        | head -n 20 \
        | while IFS= read -r target; do
            local oct_perms sym_perms risk_note
            oct_perms=$(stat -c "%a" "$target" 2>/dev/null)
            sym_perms=$(stat -c "%A" "$target" 2>/dev/null)

            if [[ -d "$target" && ! -k "$target" ]]; then
                risk_note="RISQUE: dossier modifiable par tous SANS sticky bit"
            elif [[ -d "$target" && -k "$target" ]]; then
                risk_note="Dossier partagé avec sticky bit (t)"
            else
                risk_note="RISQUE: fichier modifiable par tous (world-writable)"
            fi

            printf "    - %-35s | Octal: %-5s | %-10s | %s\n" \
                "$target" "$oct_perms" "$sym_perms" "$risk_note"
        done
}

# Fonction principale du Jalon 4
module_audit() {
    clear
    echo "========================================================================"
    echo "                 AUDIT DE SÉCURITÉ ET DES PERMISSIONS                   "
    echo "========================================================================"

    audit_passwd_users
    audit_umask_logic
    audit_suid_sgid
    audit_weak_permissions

    echo ""
    echo "========================================================================"
    read -rp "Appuyez sur Entrée pour revenir au menu principal..."
}