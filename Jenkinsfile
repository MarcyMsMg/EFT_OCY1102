pipeline {
    agent any

    stages {
        stage('Construccion') {
            steps {
                sh 'docker build -t securedev-eft:latest .'
            }
        }

        stage('SCA - Dependencias (pip-audit)') {
            steps {
                sh 'docker run --rm securedev-eft:latest sh -c "pip install -q pip-audit && pip-audit -r requirements.txt"'
            }
        }

        stage('SAST - Codigo (Bandit)') {
            steps {
                sh 'docker run --rm securedev-eft:latest sh -c "pip install -q bandit && bandit app_seguro.py create_db_seguro.py"'
            }
        }

        stage('Despliegue') {
            steps {
                sh 'docker rm -f securedev-eft || true'
                sh 'docker run -d --name securedev-eft -p 5000:5000 securedev-eft:latest'
                sh 'sleep 5'
            }
        }

        stage('DAST - OWASP ZAP') {
            steps {
                catchError(buildResult: 'UNSTABLE', stageResult: 'FAILURE') {
                    sh '''docker run --rm --network host \
                        ghcr.io/zaproxy/zaproxy:stable zap-baseline.py \
                        -t http://127.0.0.1:5000 -I'''
                }
            }
        }
    }
}

