# Monitorización del entorno de producción

Stack definido en [`monitoreo/docker-compose.yml`](../monitoreo/docker-compose.yml):

| Componente | URL | Función |
|---|---|---|
| app-produccion (Flask) | http://localhost:5000 | Aplicación en producción; expone métricas en `/metrics` |
| Prometheus v3.5.0 | http://localhost:9090 | Recolecta métricas cada 5 s (`job=app-produccion`) |
| Grafana 12.1.0 | http://localhost:3000 | Dashboard y alertas, provisionados como código |

## Métricas de seguridad instrumentadas

- `app_requests_total{endpoint,status}`: solicitudes por endpoint y código HTTP.
- `app_suspicious_requests_total{tipo}`: solicitudes con patrones de XSS o SQLi, detectadas por un `before_request`.
- `up`, `process_resident_memory_bytes`, `process_cpu_seconds_total`: disponibilidad y recursos.

## Dashboard "SecureDev - Monitoreo de seguridad en produccion"

8 paneles: estado del servicio, intentos de ataque (5 min), errores 5xx (5 min), memoria, solicitudes/s por endpoint, intentos de ataque por tipo, respuestas por código HTTP y CPU.

## Reglas de alerta (Grafana Alerting, [`alertas.yml`](../monitoreo/grafana/provisioning/alerting/alertas.yml))

| Alerta | Condición | Severidad |
|---|---|---|
| Ataques detectados (XSS / SQLi) | más de 5 solicitudes sospechosas en 1 min | critical |
| Servicio app-produccion caído | `up == 0` durante 20 s | critical |
| Errores 5xx en producción | cualquier 5xx en 1 min | warning |

## Registro de incidentes (04-12-2026)

| # | Hora aprox. | Incidente detectado | Cómo se detectó | Acción de respuesta | Resultado |
|---|---|---|---|---|---|
| INC-01 | 17:02 | Ataque XSS + SQLi contra `app-produccion` (versión vulnerable). La SQLi `UNION SELECT ... FROM sqlite_master` devolvió el esquema de la BD y `id=1'` provocó errores 500 | Alertas **Ataques detectados** y **Errores 5xx** en *Firing*; paneles con 28,8 intentos y 15 errores 5xx en 5 min | Se confirmó la explotación manualmente, se registró como V-01/V-03 y se corrigió el código (commits `8025d66`, `5dc7ba9`), validado por el pipeline (build #9/#10) | Ver INC-03 |
| INC-02 | 17:24 | Caída del servicio (contenedor detenido para la ventana de despliegue) | Alerta **Servicio app-produccion caído** en *Firing* tras 20 s; panel "Estado del servicio" en CAIDO | Despliegue de la versión corregida: `docker compose up -d --build app` | Servicio ARRIBA y alerta en Normal |
| INC-03 | 17:26 | Se repitió el mismo ataque contra la versión corregida | La alerta **Ataques detectados** sigue en *Firing* (la detección funciona) | Ninguna adicional: el XSS sale escapado (`&lt;script&gt;`) y la SQLi recibe **400** | **0 errores 5xx**, sin filtración de datos; alerta 5xx en Normal |

## Mejoras propuestas

- Agregar un contact point (correo/Slack) para notificar las alertas.
- Bloquear IPs con muchos intentos (WAF o rate limiting) a partir de la métrica de ataques.
- Centralizar logs con ELK/Kibana o Loki para correlacionarlos con las métricas.
