#!/usr/bin/env bash
# Genera trafico en la app de produccion.
#   ./simular-trafico.sh normal   -> trafico legitimo
#   ./simular-trafico.sh ataque   -> simula un atacante (XSS + SQLi)
URL=${URL:-http://localhost:5000}
MODO=${1:-normal}

if [ "$MODO" = "normal" ]; then
  for i in $(seq 1 60); do
    curl -s -o /dev/null "$URL/"
    curl -s -o /dev/null "$URL/hello?name=usuario$i"
    curl -s -o /dev/null "$URL/user?id=$(( (i % 3) + 1 ))"
    sleep 0.5
  done
else
  for i in $(seq 1 15); do
    curl -s -o /dev/null "$URL/hello?name=%3Cscript%3Ealert(document.cookie)%3C/script%3E"
    curl -s -o /dev/null "$URL/hello?name=%3Cimg%20src=x%20onerror=alert(1)%3E"
    curl -s -o /dev/null "$URL/user?id=1%20UNION%20SELECT%201,name,sql%20FROM%20sqlite_master--"
    curl -s -o /dev/null "$URL/user?id=1'%20OR%20'1'='1"
    sleep 1
  done
fi
echo "Trafico '$MODO' enviado a $URL"
