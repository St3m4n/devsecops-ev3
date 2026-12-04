# devsecops-ev3

Pipeline CI/CD DevSecOps para la Evaluación 3 de **OCY1102 Ciberseguridad en Desarrollo** (Patricio Zapata, 004D OLS).

```
GitHub ──(poll SCM)──> Jenkins: Build → Test → Deploy → Security Test ─┬─ Dependency-Check 12.2.2
                                                                       ├─ pip-audit
                                                                       └─ OWASP ZAP
                                         → Analyze (SonarQube) → Quality Gate
Dependabot ──PR──> GitHub Actions (pytest + pip-audit + Dependency Review)
Producción: app Flask ──/metrics──> Prometheus ──> Grafana (dashboard + alertas)
```

## Estructura

| Ruta | Contenido |
|---|---|
| `app.py`, `test_app.py`, `requirements.txt` | Aplicación (versión corregida), pruebas y dependencias |
| `Jenkinsfile` | Pipeline con puertas de seguridad |
| `infra/` | Jenkins (imagen + JCasC), SonarQube y OWASP ZAP en Docker Compose |
| `.github/dependabot.yml`, `.github/workflows/` | Gestión de dependencias y verificación de PRs |
| `monitoreo/` | Producción monitoreada: app + Prometheus + Grafana provisionado |
| `docs/SECURITY-REVIEW.md` | Revisiones, vulnerabilidades, correcciones y trazabilidad |
| `docs/MONITOREO.md` | Monitorización e incidentes |

## Puesta en marcha

```bash
# 1. CI/CD (definir JENKINS_ADMIN_PASSWORD y SONAR_TOKEN en infra/.env)
docker compose -f infra/docker-compose.yml up -d
# 2. Producción monitoreada (definir GRAFANA_ADMIN_PASSWORD en monitoreo/.env)
docker compose -f monitoreo/docker-compose.yml up -d --build
# 3. Tráfico de prueba
bash monitoreo/simular-trafico.sh normal
bash monitoreo/simular-trafico.sh ataque
```

La versión vulnerable original está en el commit `a76d80e`.
