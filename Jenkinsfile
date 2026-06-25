pipeline {
    agent any

    options {
        timestamps()
    }

    stages {
        stage('Checkout Source Code') {
            steps {
                checkout scm
            }
        }

        stage('Check Python Version') {
            steps {
                sh '''
                    python3 --version
                '''
            }
        }

        stage('Setup Python Environment') {
            steps {
                sh '''
                    rm -rf .venv
                    python3 -m venv .venv
                    . .venv/bin/activate
                    python -m pip install --upgrade pip
                '''
            }
        }

        stage('Install Dependencies') {
            steps {
                sh '''
                    . .venv/bin/activate
                    pip install -r requirements.txt
                '''
            }
        }

        stage('Syntax Check') {
            steps {
                sh '''
                    . .venv/bin/activate
                    python -m py_compile app/parser.py
                    python -m py_compile app/analyzer.py
                    python -m py_compile app/main.py
                    python -m py_compile app/system_monitor.py
                    python -m py_compile app/pipeline_validator.py
                '''
            }
        }

        stage('Run Unit Test') {
            steps {
                sh '''
                    . .venv/bin/activate
                    python -m pytest tests -v
                '''
            }
        }

        stage('Run Sample Log Analysis') {
            steps {
                sh '''
                    mkdir -p logs
                    . .venv/bin/activate
                    python -m app.main \
                        --file data/sample_user_logs.csv \
                        --export logs/alert_report.csv
                '''
            }
        }

        stage('Validate Pipeline Output') {
            steps {
                sh '''
                    . .venv/bin/activate
                    python -m app.pipeline_validator \
                        --csv data/sample_user_logs.csv \
                        --report logs/alert_report.csv
                '''
            }
        }
    }

    post {
        always {
            archiveArtifacts artifacts: 'logs/*.csv', allowEmptyArchive: true
        }

        success {
            echo 'Pipeline berhasil. Parser, analyzer, sample log analysis, dan report valid.'
        }

        failure {
            echo 'Pipeline gagal. Periksa console output Jenkins.'
        }
    }
}
