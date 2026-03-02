#!/bin/bash

# ==========================================
# 1. Configuración y Colores
# ==========================================

GREEN="\e[32m"
RED="\e[31m"
BLUE="\e[34m"
YELLOW="\e[33m"
RESET="\e[0m"


# ==========================================
# 2. Comprobación de Dependencias
# ==========================================
check_dependencies() {
    echo -e "${BLUE}[*] Comprobando el arsenal de herramientas...${RESET}"
    local dependencias_faltantes=0
    # Lista de herramientas que usa nuestro script
    local herramientas=("nmap" "whatweb" "curl" "ffuf" "wpscan" "nuclei" "nikto" "awk" "grep")

    for herramienta in "${herramientas[@]}"; do
        if ! command -v "$herramienta" >/dev/null 2>&1; then
            echo -e "  ${RED}[!] Falta: $herramienta${RESET}"
            dependencias_faltantes=1
        else
            echo -e "  ${GREEN}[+] $herramienta ... OK${RESET}"
        fi
    done

    # Si falta al menos una, detenemos el script para que el usuario la instale
    if [ $dependencias_faltantes -eq 1 ]; then
        echo -e "\n${YELLOW}[!] Error: Faltan dependencias críticas. Instálalas antes de ejecutar el Auto-Recon.${RESET}"
        exit 1
    fi
    echo -e "${GREEN}[+] Todas las dependencias están instaladas. ¡Vamos al lío!${RESET}\n"
}

# Llevamos a cabo la comprobación antes de hacer nada más:
check_dependencies

# (A partir de aquí, sigue tu código normal de validación: if [ "$#" -ne 2 ]; then...)


# ==========================================
# 3. Validación de Argumentos
# ==========================================

if [ "$#" -ne 2 ]; then
    echo -e "${RED}[!] Error: Parámetros incorrectos.${RESET}"
    echo -e "Uso: $0 <IP_OBJETIVO> <NOMBRE_MAQUINA>"
    echo -e "Ejemplo: $0 10.10.10.50 InternalServer"
    exit 1
fi

TARGET_IP=$1
TARGET_NAME=$2

# ==========================================
# 4. Definición de Funciones Modulares
# ==========================================

enum_web() {
    local port=$1
    local protocol=$2

    # Lazy Loading: Solo creamos la carpeta si entramos a esta función
    mkdir -p "$TARGET_NAME/content"
    echo -e "\n${BLUE}[*] Iniciando módulo Web en el puerto $port...${RESET}"
    
    local BASE_URL="$protocol://$TARGET_IP:$port"
    
    # --- 1. RECONOCIMIENTO PASIVO ---
    echo -e "  ├── Ejecutando WhatWeb..."
    whatweb $BASE_URL > "$TARGET_NAME/content/whatweb_$port.txt"
    
    # --- 2. DETECCIÓN DE REDIRECCIONES / VHOSTS ---
    echo -e "  ├── Buscando redirecciones de dominio..."
    DOMINIO_DETECTADO=$(curl -s -I "$BASE_URL" | grep -i "^Location:" | awk '{print $2}' | awk -F/ '{print $3}')

    if [ ! -z "$DOMINIO_DETECTADO" ]; then
        echo -e "  ${YELLOW}[!] Redirección detectada hacia: $DOMINIO_DETECTADO${RESET}"
        echo -e "  ${YELLOW}[?] ¿Deseas añadirlo a /etc/hosts y usarlo como objetivo principal? (s/n)${RESET}"
        read -p "  Respuesta: " respuesta
        if [ "$respuesta" == "s" ]; then
            echo -e "$TARGET_IP\t$DOMINIO_DETECTADO" | sudo tee -a /etc/hosts > /dev/null
            BASE_URL="$protocol://$DOMINIO_DETECTADO:$port"
            echo -e "  ├── Objetivo actualizado a: $BASE_URL"
        fi
    fi

    # --- 3. AUTODISPARO DE WPSCAN ---
    # Buscamos "WordPress" silenciosamente (-iq). Si lo encuentra, dispara wpcan en segundo plano (&)
    if grep -iq "WordPress" "$TARGET_NAME/content/whatweb_$port.txt"; then
        echo -e "  ${YELLOW}[!] ¡WordPress detectado! Lanzando WPScan en segundo plano...${RESET}"
        wpscan --url "$BASE_URL" --enumerate u,vp > "$TARGET_NAME/content/wpscan_$port.txt" 2>/dev/null &
    fi

    # --- 4. DASHBOARD DE INTELIGENCIA ---
    echo -e "\n  ==================================================="
    echo -e "  ${BLUE} RESUMEN DE INTELIGENCIA WEB - PUERTO $port${RESET}"
    echo -e "  ==================================================="
    echo -e "   [+] Objetivo Actual: $BASE_URL"
    
    # Limpiamos la salida de WhatWeb para mostrar solo las tecnologías clave en pantalla
   
    TECNOLOGIAS=$(cat "$TARGET_NAME/content/whatweb_$port.txt" | grep -oP '(?<=\[)[^\]]+(?=\])' | head -n 8 | paste -sd ", ")
    echo -e "   [+] Tecnologías: ${YELLOW}$TECNOLOGIAS${RESET}"
    
    if [ "$port" == "443" ] || [ "$protocol" == "https" ]; then echo -e "   [+] Cifrado: SSL/TLS Activo"; fi
    echo -e "  ===================================================\n"

    # --- 5. MENÚ INTERACTIVO DE ATAQUE ---
    echo -e "  ${YELLOW}[?] Basado en lo anterior, ¿qué deseas lanzar contra $BASE_URL?${RESET}"
    echo -e "    1) Fuzzing Básico (Directorios - ffuf)"
    echo -e "    2) Fuzzing Específico (Directorios + Archivos .php/.txt - ffuf)"
    echo -e "    3) Escaneo de Vulnerabilidades (Nuclei - Plantillas Web)"
    echo -e "    4) Escaneo de Servidor Antiguo (Nikto - Ruidoso)"
    echo -e "    5) Saltar y continuar"
    read -p "    Selecciona una opción (1-5): " web_opt

    case $web_opt in
        1)
            echo -e "    ├── Fuzzeando directorios..."
            ffuf -w /usr/share/wordlists/seclists/Discovery/Web-Content/raft-small-words.txt -u "$BASE_URL/FUZZ" -mc 200,301,302,403 -o "$TARGET_NAME/content/ffuf_dirs_$port.md" -of md > /dev/null 2>&1
            ;;
        2)
            echo -e "    ├── Fuzzeando archivos (Añadiendo extensiones)..."
            ffuf -w /usr/share/wordlists/seclists/Discovery/Web-Content/raft-small-words.txt -u "$BASE_URL/FUZZ" -e .php,.txt,.html -mc 200,301,302,403 -o "$TARGET_NAME/content/ffuf_files_$port.md" -of md > /dev/null 2>&1
            ;;
        3)
            echo -e "    ├── Lanzando Nuclei..."
            nuclei -u "$BASE_URL" -t http/ -o "$TARGET_NAME/content/nuclei_$port.txt" > /dev/null 2>&1
            ;;
        4)
            echo -e "    ├── Lanzando Nikto..."
            nikto -h "$BASE_URL" > "$TARGET_NAME/content/nikto_$port.txt" 2>/dev/null
            ;;
        *)
            echo -e "    └── Saltando fase ofensiva web."
            ;;
    esac
    echo -e "  └── Módulo Web finalizado para el puerto $port.\n"
}

# ==========================================
# 5. Flujo Principal del Script (Main)
# ==========================================

# 5.1. Workspace
echo -e "${GREEN}[+] Creando estructura de directorios para $TARGET_NAME...${RESET}"
mkdir -p "$TARGET_NAME"/{nmap,content,exploits,loot}

# 5.2. Escaneo Rápido (Fast Scan)
echo -e "${GREEN}[+] Ejecutando escaneo rápido de puertos en $TARGET_IP...${RESET}"
sudo nmap -sS -p- --min-rate 5000 -n -Pn $TARGET_IP -oG "$TARGET_NAME/nmap/fast_scan.gnmap" > /dev/null 2>&1

# 5.3. Extracción de Puertos
echo -e "${GREEN}[+] Extrayendo puertos abiertos...${RESET}"
PORTS=$(cat "$TARGET_NAME/nmap/fast_scan.gnmap" | grep -oP '\d{1,5}/open' | awk -F "/" '{print $1}' | paste -sd ',')

if [ -z "$PORTS" ]; then
    echo -e "${RED}[!] No se encontraron puertos abiertos. Saliendo...${RESET}"
    exit 1
fi

echo -e "${YELLOW}[*] Puertos descubiertos: $PORTS${RESET}"

# 5.4. Escaneo Profundo (Deep Scan)

echo -e "${GREEN}[+] Ejecutando escaneo profundo en los puertos descubiertos...${RESET}"
sudo nmap -sC -sV -p $PORTS $TARGET_IP -oN "$TARGET_NAME/nmap/deep_scan.nmap" > /dev/null 2>&1

# 5.5. Motor de Decisiones
echo -e "${GREEN}[+] Analizando puertos para lanzar submódulos...${RESET}"

# Analiza si el 80 está en la lista de puertos (usamos \b para que no confunda el 80 con el 8080)
if echo "$PORTS" | grep -q "\b80\b"; then
    enum_web 80 "http"
fi

if echo "$PORTS" | grep -q "\b443\b"; then
    enum_web 443 "https"
fi

echo -e "${GREEN}[+] ¡Reconocimiento inicial completado! Revisa la carpeta $TARGET_NAME.${RESET}"
