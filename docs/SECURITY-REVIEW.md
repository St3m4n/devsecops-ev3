# Informe de revisiones de seguridad y trazabilidad del SDLC

**Proyecto:** SecureDev demo (app Flask) — EV3 OCY1102 Ciberseguridad en Desarrollo
**Autor:** Patricio Zapata — Sección 004D OLS — Docente: Cesar Arévalo
**Fecha:** 04-12-2026
**Pipeline:** Jenkins `pipeline-ev3` (http://localhost:8080/job/pipeline-ev3/) — definido en [`Jenkinsfile`](../Jenkinsfile)

## 1. Herramientas y etapa del SDLC en que actúan

| Etapa del pipeline | Herramienta | Tipo de revisión | Qué revisa | Evidencia (artefacto del build) |
|---|---|---|---|---|
| Test | pytest + pytest-cov | Pruebas unitarias y de regresión de seguridad | Comportamiento, XSS/SQLi corregidos, cabeceras | `test-results.xml`, cobertura en consola |
| Security Test | OWASP Dependency-Check 12.2.2 | SCA (dependencias) contra NVD | CVE en bibliotecas instaladas en `venv` | `dependency-check-report.html/json/xml` |
| Security Test | pip-audit | SCA (dependencias) contra PyPI/OSV | Vulnerabilidades en `requirements.txt` | `pip-audit-report.txt` |
| Security Test | OWASP ZAP 2.17.0 (spider + active scan) | DAST (prueba dinámica) | App desplegada en `http://jenkins:5000` | `zap-report.html`, `zap-alerts.json` |
| Analyze | SonarQube Community 26.11 | SAST + importación de Dependency-Check | Código propio y CVE importados | Proyecto `devsecops-ev3` en SonarQube |
| Quality Gate | API de SonarQube | Puerta de calidad | Aprobación del Quality Gate | Consola del build |
| GitHub (cada PR) | Dependabot + Dependency Review + pip-audit | Gestión de dependencias | Actualizaciones y nuevas vulnerabilidades | PR #1–#8, workflow `Verificacion de dependencias` |
| Producción | Prometheus + Grafana | Monitorización | Disponibilidad, errores 5xx, intentos de ataque | Dashboard y alertas (ver [MONITOREO.md](MONITOREO.md)) |

**Puertas de seguridad (el build falla si no se cumplen):** Dependency-Check con `failedTotalCritical: 1` y `failedTotalHigh: 1`; pip-audit sin vulnerabilidades; Quality Gate de SonarQube en `OK`.

## 2. Resultados de la revisión inicial (código vulnerable)

Builds **#4** (commit `d0919e3`) y **#6** (commit `a76d80e`).

| Herramienta | Resultado |
|---|---|
| Dependency-Check 12.2.2 | **17 CVE**: 1 crítica, 4 altas, 10 medias, 2 bajas (Werkzeug 2.0.1: 10, Jinja2 3.0.1: 5, Flask 2.0.1: 2). La más grave: CVE-2022-29361 (CVSS 9.8, Werkzeug). |
| pip-audit | **60 vulnerabilidades en 7 paquetes**: werkzeug (20), urllib3 (12), jinja2 (10), requests (8), flask (4), idna (4), pytest (2) |
| OWASP ZAP | **3 High, 6 Medium, 8 Low** |
| SonarQube | **21 problemas de seguridad**, calificación de seguridad **E** (17 CVE importados + 4 del código) |

## 3. Vulnerabilidades identificadas, corrección y verificación

| ID | Vulnerabilidad | Detectada por | CWE | Riesgo | Corrección aplicada | Commit | Verificado en |
|---|---|---|---|---|---|---|---|
| V-01 | XSS reflejado en `/hello?name=` | ZAP (High), prueba manual | CWE-79 | Alto | `markupsafe.escape()` sobre la entrada + CSP | `8025d66` | Build #8: ZAP sin XSS; test `test_xss_reflejado_se_escapa` |
| V-02 | XSS basado en DOM en `/hello` | ZAP (High) | CWE-79 | Alto | Igual que V-01 | `8025d66` | Build #8 |
| V-03 | Inyección SQL en `/user?id=` (permitía extraer `sqlite_master`) | ZAP (High), prueba manual | CWE-89 | Alto | Consulta parametrizada (`?`) + validación numérica (400) | `8025d66` | Build #8; tests `test_sqli_*` |
| V-04 | Exposición de errores de BD al usuario | Revisión manual / ZAP | CWE-209 | Medio | Mensaje genérico 500, detalle solo en log | `8025d66` | `test_error_no_expone_detalles` |
| V-05 | `SECRET_KEY` escrita en el código | SonarQube S2068 | CWE-798 | Alto | Lectura desde variable de entorno; valor aleatorio por defecto | `8025d66` | SonarQube build #8 |
| V-06 | Modo debug activo | SonarQube S4507 | CWE-489 | Medio | `debug` controlado por `FLASK_DEBUG`, desactivado por defecto | `8025d66` | SonarQube build #8 |
| V-07 | Escucha en todas las interfaces (`0.0.0.0`) | SonarQube S8392 (Blocker) | CWE-668 | Medio | `APP_HOST` por entorno, por defecto `127.0.0.1` (solo contenedores lo abren) | `8025d66` | SonarQube build #8 |
| V-08 | Sin cabecera anti-clickjacking | ZAP (Medium) | CWE-1021 | Medio | `X-Frame-Options: DENY` y `frame-ancestors 'none'` | `8025d66` | Build #8 |
| V-09 | Sin Content-Security-Policy | ZAP (Medium) | CWE-693 | Medio | CSP `default-src 'self'` | `8025d66` | Build #8 |
| V-10 | Cabecera `Server` revela versiones | ZAP (Low) | CWE-497 | Bajo | `Server: SecureDev` sin versión | `8025d66` | Build #8 |
| V-11 | Falta `X-Content-Type-Options` | ZAP (Low) | CWE-693 | Bajo | `X-Content-Type-Options: nosniff` | `8025d66` | Build #8 |
| V-12 | CSP sin `form-action`/`base-uri` | ZAP (Medium) en build #8 | CWE-693 | Medio | Directivas `form-action 'self'; base-uri 'self'` | `5dc7ba9` | Build #9: ZAP 0/0/0 |
| V-13 | Protección CSRF desactivada | SonarQube S4502 | CWE-352 | Medio | `CSRFProtect` de Flask-WTF | `5dc7ba9` | Build #9: SonarQube 0 problemas |
| V-14 | 17 CVE / 60 vulnerabilidades en dependencias | Dependency-Check, pip-audit, Dependabot | Varios | Crítico | Actualización con Dependabot (PR #5, #6, #7, #8) | `69b70a0`…`5ef7da6` | Build #8: Dependency-Check 0 CVE, pip-audit sin hallazgos |

## 4. Resultado final (build #10, commit `13f96cf`)

| Herramienta | Antes (build #4/#6) | Después (build #10) |
|---|---|---|
| Dependency-Check | 17 CVE (1 crítica) | **0** |
| pip-audit | 60 vulnerabilidades | **0** ("No known vulnerabilities found") |
| OWASP ZAP | 3 High / 6 Medium / 8 Low | **0 / 0 / 0** |
| SonarQube | 21 problemas, seguridad **E** | **0 problemas, seguridad A**, cobertura 93,8 %, Quality Gate **Passed** |
| Pruebas | 4 | **12** (6 de regresión de seguridad) |

## 5. Trazabilidad: historial de ejecuciones del pipeline

| Build | Hora | Commit | Resultado | Observación |
|---|---|---|---|---|
| #1 | 16:48 | `7153f02` | FAILURE | Credencial `nvd-api-key` aún no existía |
| #2 | 16:50 | `d0919e3` | FAILURE | Credencial creada en el almacén del usuario, no en el global |
| #3 | 16:56 | `d0919e3` | FAILURE | Igual que #2; se movió la credencial al almacén global |
| #4 | 16:57 | `d0919e3` | SUCCESS | **Línea base vulnerable**; primera descarga del NVD (438.461 registros) |
| #5 | 16:58 | `a76d80e` | ABORTED | Detenido para no competir con #4 por la base del NVD |
| #6 | 17:09 | `a76d80e` | SUCCESS | Línea base vulnerable con Jenkinsfile ajustado |
| #7 | 17:20 | `5656c95` | SUCCESS | Disparado por la fusión de PRs de Dependabot |
| #8 | 17:21 | `8025d66` | SUCCESS | Primera corrección; quedan 4 Medium en ZAP y 1 problema en Sonar |
| #9 | 17:24 | `5dc7ba9` | SUCCESS | Segunda corrección: todos los análisis en cero |
| #10 | 17:30 | `13f96cf` | SUCCESS | Cobertura en SonarQube + etapa Quality Gate (OK) |

Cada build archiva sus reportes como artefactos en Jenkins (`/job/pipeline-ev3/<n>/artifact/`), y cada commit queda enlazado al build por su hash (`Commit: <sha> - Build #<n>` en la consola).

## 6. Riesgos residuales y mejoras propuestas

- La clave del NVD se pasa a Dependency-Check por interpolación Groovy (Jenkins lo advierte). Queda enmascarada en el log; como mejora, usar el campo `nvdCredentialsId` cuando el plugin lo resuelva bien.
- El servidor de desarrollo de Flask sirve producción; se recomienda gunicorn detrás de un proxy inverso con TLS.
- SonarQube usa la base de datos embebida (solo evaluación); en producción usar PostgreSQL.
- SonarQube no permite webhooks hacia direcciones internas; el Quality Gate se consulta por API.
