pipeline {
    agent any
    options {
        timeout(time: 60, unit: 'MINUTES')
        buildDiscarder(logRotator(numToKeepStr: '20'))
    }
    environment {
        SCANNER_HOME = tool 'SonarScanner'
        APP_URL      = 'http://jenkins:5000'
        ZAP          = 'http://zap:8090'
    }
    stages {
        stage('Build') {
            steps {
                echo "Commit: ${env.GIT_COMMIT} - Build #${env.BUILD_NUMBER}"
                sh 'python3 -m venv venv'
                sh '. venv/bin/activate && pip install --quiet --upgrade pip && pip install -r requirements.txt'
                sh '. venv/bin/activate && pip freeze | tee dependencias-instaladas.txt'
            }
        }
        stage('Test') {
            steps {
                sh '. venv/bin/activate && python -m pytest -v --junitxml=test-results.xml --cov=app --cov-report=xml --cov-report=term'
            }
            post { always { junit 'test-results.xml' } }
        }
        stage('Deploy') {
            steps {
                sh 'pkill -f "python app.py" || true'
                sh '''. venv/bin/activate
                      # APP_HOST=0.0.0.0 solo en el entorno de pruebas para que ZAP (otro contenedor) alcance la app
                      APP_HOST=0.0.0.0 JENKINS_NODE_COOKIE=dontKillMe nohup python app.py > app.log 2>&1 &
                      sleep 5
                      curl -s "http://localhost:5000/hello?name=DEPLOY-OK"'''
            }
        }
        stage('Security Test') {
            parallel {
                stage('Dependency-Check') {
                    steps {
                        withCredentials([string(credentialsId: 'nvd-api-key', variable: 'NVD_API_KEY')]) {
                            dependencyCheck odcInstallation: 'DC-12',
                                additionalArguments: "--scan ./venv --format JSON --format HTML --format XML --enableExperimental --disableOssIndex --disableAssembly --nvdApiKey ${NVD_API_KEY}"
                        }
                        // Puerta de seguridad: el build falla si hay CVE criticos o altos en las dependencias
                        dependencyCheckPublisher pattern: 'dependency-check-report.xml',
                            failedTotalCritical: 1, failedTotalHigh: 1, stopBuild: true
                    }
                }
                stage('pip-audit') {
                    steps {
                        // Puerta de seguridad: pip-audit devuelve error si encuentra vulnerabilidades conocidas
                        sh '''. venv/bin/activate && pip install --quiet pip-audit
                              pip-audit -r requirements.txt > pip-audit-report.txt; rc=$?
                              cat pip-audit-report.txt
                              exit $rc'''
                    }
                }
                stage('OWASP ZAP') {
                    steps {
                        sh '''
                            for i in $(seq 1 30); do curl -s $ZAP/JSON/core/view/version/ && break; sleep 5; done
                            curl -s "$ZAP/JSON/core/action/newSession/?overwrite=true" > /dev/null
                            for U in "$APP_URL/" "$APP_URL/hello?name=test" "$APP_URL/user?id=1"; do
                                curl -s "$ZAP/JSON/core/action/accessUrl/?url=$(python3 -c "import urllib.parse,sys;print(urllib.parse.quote(sys.argv[1],safe=''))" "$U")" > /dev/null
                            done
                            SID=$(curl -s "$ZAP/JSON/spider/action/scan/?url=$APP_URL/" | grep -o '[0-9]\\+')
                            while [ "$(curl -s "$ZAP/JSON/spider/view/status/?scanId=$SID" | grep -o '[0-9]\\+')" != "100" ]; do sleep 3; done
                            AID=$(curl -s "$ZAP/JSON/ascan/action/scan/?url=$APP_URL/&recurse=true" | grep -o '[0-9]\\+')
                            echo "Escaneo activo ZAP id=$AID"
                            while [ "$(curl -s "$ZAP/JSON/ascan/view/status/?scanId=$AID" | grep -o '[0-9]\\+')" != "100" ]; do sleep 5; done
                            curl -s "$ZAP/OTHER/core/other/htmlreport/" -o zap-report.html
                            curl -s "$ZAP/JSON/core/view/alerts/?baseurl=$APP_URL" -o zap-alerts.json
                            echo "Resumen de alertas ZAP (por riesgo):"
                            curl -s "$ZAP/JSON/alert/view/alertsSummary/?baseurl=$APP_URL" | tee zap-summary.json
                        '''
                    }
                }
            }
        }
        stage('Analyze') {
            steps {
                withSonarQubeEnv('sonarqube') {
                    sh '''${SCANNER_HOME}/bin/sonar-scanner \
                        -Dsonar.projectKey=devsecops-ev3 \
                        -Dsonar.projectName=devsecops-ev3 \
                        -Dsonar.sources=. \
                        -Dsonar.exclusions=venv/**,monitoreo/**,infra/**,docs/** \
                        -Dsonar.python.version=3.13 \
                        -Dsonar.python.coverage.reportPaths=coverage.xml \
                        -Dsonar.coverage.exclusions=test_*.py \
                        -Dsonar.dependencyCheck.jsonReportPath=dependency-check-report.json \
                        -Dsonar.dependencyCheck.htmlReportPath=dependency-check-report.html'''
                }
            }
        }
        stage('Quality Gate') {
            steps {
                // Consulta el resultado del Quality Gate en la API de SonarQube; falla el build si no aprueba
                withSonarQubeEnv('sonarqube') {
                    sh '''
                        TASK_URL=$(grep ceTaskUrl .scannerwork/report-task.txt | cut -d= -f2-)
                        for i in $(seq 1 30); do
                            STATUS=$(curl -s -u "$SONAR_AUTH_TOKEN:" "$TASK_URL" | grep -o '"status":"[A-Z_]*"' | head -1 | cut -d'"' -f4)
                            [ "$STATUS" = "SUCCESS" ] && break; sleep 3
                        done
                        GATE=$(curl -s -u "$SONAR_AUTH_TOKEN:" "$SONAR_HOST_URL/api/qualitygates/project_status?projectKey=devsecops-ev3" | grep -o '"status":"[A-Z]*"' | head -1 | cut -d'"' -f4)
                        echo "Quality Gate de SonarQube: $GATE"
                        [ "$GATE" = "OK" ]
                    '''
                }
            }
        }
    }
    post {
        always {
            archiveArtifacts artifacts: 'dependencias-instaladas.txt, pip-audit-report.txt, zap-report.html, zap-alerts.json, zap-summary.json, dependency-check-report.*, app.log', allowEmptyArchive: true
        }
    }
}
